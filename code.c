/*clang -O2 -g -target bpf -c xdp_syn_kern.c -o xdp_syn_kern.o  
command to compile*/
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/ipv6.h>
#include <bpf/bpf_helpers.h>
#include <linux/in.h>
#include <linux/in6.h>

#define LIMIT 10
#define WINDOW_NS 1000000000
#define SYN_TIMEOUT_NS 60000000000ULL   // 60 seconds
#define MAX_QUEUE_SIZE 1000

/* Counter map
   key 0 3 PASS packets
   key 1 3 DROPPED packets
*/

struct syn_key {
    __u32 src_ip;
    __u16 src_port;
    __u16 dst_port;
};

struct syn_entry {
    __u64 timestamp;
};
/* Counter map */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} packet_counters SEC(".maps");

/* SYN rate tracking */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} syn_stats SEC(".maps");

/* Handshake statistics
   key 0 3 SYN received
   key 1 3 ACK received
*/

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} handshake_stats SEC(".maps");

/* SYN queue map */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1000);
    __type(key, struct syn_key);
    __type(value, struct syn_entry);
} syn_queue SEC(".maps");

/* Per-IP statistics */
struct ip_stats {
    __u32 syn_count;
    __u32 ack_count;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 10000);
    __type(key, __u32);   // src_ip
    __type(value, struct ip_stats);
} ip_stats_map SEC(".maps");

/* Blacklist map */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1000);
    __type(key, __u32);
    __type(value, __u8);
} blacklist SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} queue_size_map SEC(".maps");

SEC("xdp")
int xdp_tcp_syn(struct xdp_md *ctx)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    struct ethhdr *eth = data;

    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    if (eth->h_proto != __constant_htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);

    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    if (ip->protocol != IPPROTO_TCP)
        return XDP_PASS;

    struct tcphdr *tcp = (void *)((unsigned char *)ip + ip->ihl * 4);

    if ((void *)(tcp + 1) > data_end)
        return XDP_PASS;

    __u32 src_ip = ip->saddr;

    __u32 pass_key = 0;
    __u32 drop_key = 1;

    __u64 *pass_counter = bpf_map_lookup_elem(&packet_counters, &pass_key);
    __u64 *drop_counter = bpf_map_lookup_elem(&packet_counters, &drop_key);
    __u32 qkey = 0;
    __u64 *queue_size = bpf_map_lookup_elem(&queue_size_map, &qkey);
    __u8 *blocked = bpf_map_lookup_elem(&blacklist, &src_ip);

    if (blocked) {
	    if (drop_counter)
		(*drop_counter)++;
	    return XDP_DROP;
    }

    __u32 size_key = 0;
    __u32 time_key = 1;

    __u64 *syn_count = bpf_map_lookup_elem(&syn_stats, &size_key);
    __u64 *window_time = bpf_map_lookup_elem(&syn_stats, &time_key);

    if (!syn_count || !window_time)
	return XDP_PASS;
    
    if (tcp->syn && !tcp->ack) {
	
    if (tcp->syn && !tcp->ack) {
	
	struct ip_stats *stats;
	stats = bpf_map_lookup_elem(&ip_stats_map, &src_ip);

	if (!stats) {
	    struct ip_stats new = {1, 0};
	    bpf_map_update_elem(&ip_stats_map, &src_ip, &new, BPF_ANY);
	    stats = bpf_map_lookup_elem(&ip_stats_map, &src_ip);
	} else if(stats){
	    stats->syn_count++;
	}
	__u32 dynamic_limit = LIMIT;

	if (queue_size) {
	    if (*queue_size > 750) {
		dynamic_limit = 5;
	    } else if (*queue_size > 500) {
		dynamic_limit = 10;
	    } else {
		dynamic_limit = 20;
	    }
	}
	if (stats && stats->syn_count > 50 && stats->ack_count * 5 < stats->syn_count) {
	    __u8 val = 1;
	    bpf_map_update_elem(&blacklist, &src_ip, &val, BPF_ANY);
	}
        __u32 syn_stat_key = 0;
        __u64 *syn_total = bpf_map_lookup_elem(&handshake_stats, &syn_stat_key);

        if (syn_total)
            (*syn_total)++;
                      
            
        __u64 now = bpf_ktime_get_ns();

	/* Step 1: Window logic (ONLY here) */
	__u64 old_time = *window_time;

	if (old_time == 0 || now - old_time >= WINDOW_NS) {
	    *window_time = now;
	    *syn_count = 1;   // reset AND count this packet
	} else {
	    (*syn_count)++;
	}

	/* Step 3: Rate limiting */
	if (*syn_count > dynamic_limit) {
	    if (drop_counter)
		(*drop_counter)++;
	    return XDP_DROP;
	}

	/* Step 4: Cleanup stale entries */
	__u64 now_clean = now;

	#pragma unroll
	for (int i = 0; i < 5; i++) {
	    struct syn_key temp_key = {};
	    temp_key.src_ip = src_ip;
	    temp_key.src_port = tcp->source - i;
	    temp_key.dst_port = tcp->dest;

	    struct syn_entry *temp_entry;
	    temp_entry = bpf_map_lookup_elem(&syn_queue, &temp_key);

	    if (temp_entry) {
		if (now_clean - temp_entry->timestamp > SYN_TIMEOUT_NS) {
		    if (bpf_map_delete_elem(&syn_queue, &temp_key) == 0) {
			    if (queue_size && *queue_size > 0)
				(*queue_size)--;
			}
		}
	    }
	}

	/* Step 5: Queue full check */
	if (queue_size && *queue_size >= MAX_QUEUE_SIZE) {
	    if (drop_counter)
		(*drop_counter)++;
	    return XDP_DROP;
	}

	/* Step 6: Insert into queue */
	struct syn_key key = {};
	key.src_ip = ip->saddr;
	key.src_port = tcp->source;
	key.dst_port = tcp->dest;

	struct syn_entry entry = {};
	entry.timestamp = now;

	struct syn_entry *old_entry = bpf_map_lookup_elem(&syn_queue, &key);
	int is_new = 0;

	if (!old_entry) {
	    is_new = 1;
	} else {
	    if (now - old_entry->timestamp > SYN_TIMEOUT_NS) {
		bpf_map_delete_elem(&syn_queue, &key);
		is_new = 1;
	    }
	}

	bpf_map_update_elem(&syn_queue, &key, &entry, BPF_ANY);

	if (queue_size && is_new)
	    (*queue_size)++;

	if (pass_counter)
	    (*pass_counter)++;

	return XDP_PASS;
    }
    
    
    /* ACK handling */
    else if (!tcp->syn && tcp->ack) {

	    /* Step 0: Cleanup BEFORE processing */
	    __u64 now_clean = bpf_ktime_get_ns();

	    #pragma unroll
	    for (int i = 0; i < 5; i++) {
		struct syn_key temp_key = {};
		temp_key.src_ip = ip->daddr;
		temp_key.src_port = tcp->dest - i;
		temp_key.dst_port = tcp->source;

		struct syn_entry *temp_entry;
		temp_entry = bpf_map_lookup_elem(&syn_queue, &temp_key);

		if (temp_entry) {
		    if (now_clean - temp_entry->timestamp > SYN_TIMEOUT_NS) {
		        if (bpf_map_delete_elem(&syn_queue, &temp_key) == 0) {
			    if (queue_size && *queue_size > 0)
				(*queue_size)--;
			}
		    }
		}
	    }

	    struct syn_key key = {};
	    key.src_ip = ip->daddr;
	    key.src_port = tcp->dest;
	    key.dst_port = tcp->source;

	    struct syn_entry *entry;
	    entry = bpf_map_lookup_elem(&syn_queue, &key);

	    if (entry) {

		if (now_clean - entry->timestamp > SYN_TIMEOUT_NS) {
		    if (bpf_map_delete_elem(&syn_queue, &key) == 0) {
		        if (queue_size && *queue_size > 0)
		            (*queue_size)--;
		    }

		    if (drop_counter)
		        (*drop_counter)++;

		    return XDP_DROP;
		}

		struct ip_stats *stats;
		__u32 client_ip = ip->daddr;
		stats = bpf_map_lookup_elem(&ip_stats_map, &client_ip);

		if (stats) {
		    stats->ack_count++;
		}

		__u32 ack_stat_key = 1;
		__u64 *ack_total = bpf_map_lookup_elem(&handshake_stats, &ack_stat_key);

		if (ack_total)
		    (*ack_total)++;

		if (bpf_map_delete_elem(&syn_queue, &key) == 0) {
		    if (queue_size && *queue_size > 0)
		        (*queue_size)--;
		}

		if (pass_counter)
		    (*pass_counter)++;
	    }
	    else {
		if (drop_counter)
		    (*drop_counter)++;
		return XDP_DROP;
	    }
	}
    return XDP_PASS;
}
char LICENSE[] SEC("license") = "GPL";