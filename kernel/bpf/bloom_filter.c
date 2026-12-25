// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) 2021 Facebook
 * Backported for Linux 4.19 / 5.10 BPF subsystem (Android 6.1 bpfloader compat)
 */
#include <linux/bitmap.h>
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/err.h>
#include <linux/jhash.h>
#include <linux/log2.h>
#include <linux/random.h>
#include <linux/slab.h>

#define BLOOM_CREATE_FLAG_MASK (BPF_F_NUMA_NODE | BPF_F_ZERO_SEED | BPF_F_ACCESS_MASK)

struct bpf_bloom_filter {
	struct bpf_map map;
	u32 bitset_mask;
	u32 hash_seed;
	u32 nr_hash_funcs;
	/* aligned to 8 bytes */
	unsigned long bitset[];
};

static u32 hash(struct bpf_bloom_filter *bloom, void *value,
		u32 value_size, u32 index)
{
	u32 h;

	if (likely(value_size % 4 == 0))
		h = jhash2(value, value_size / 4, bloom->hash_seed + index);
	else
		h = jhash(value, value_size, bloom->hash_seed + index);

	return h & bloom->bitset_mask;
}

static int bloom_map_peek_elem(struct bpf_map *map, void *value)
{
	struct bpf_bloom_filter *bloom =
		container_of(map, struct bpf_bloom_filter, map);
	u32 i, h;

	for (i = 0; i < bloom->nr_hash_funcs; i++) {
		h = hash(bloom, value, map->value_size, i);
		if (!test_bit(h, bloom->bitset))
			return -ENOENT;
	}

	return 0;
}

static int bloom_map_push_elem(struct bpf_map *map, void *value, u64 flags)
{
	struct bpf_bloom_filter *bloom =
		container_of(map, struct bpf_bloom_filter, map);
	u32 i, h;

	if (flags != BPF_ANY)
		return -EINVAL;

	for (i = 0; i < bloom->nr_hash_funcs; i++) {
		h = hash(bloom, value, map->value_size, i);
		set_bit(h, bloom->bitset);
	}

	return 0;
}

static int bloom_map_pop_elem(struct bpf_map *map, void *value)
{
	return -EOPNOTSUPP;
}

static int bloom_map_delete_elem(struct bpf_map *map, void *value)
{
	return -EOPNOTSUPP;
}

static int bloom_map_get_next_key(struct bpf_map *map, void *key, void *next_key)
{
	return -EOPNOTSUPP;
}

static struct bpf_map *bloom_map_alloc(union bpf_attr *attr)
{
	int numa_node = bpf_map_attr_numa_node(attr);
	struct bpf_map_memory mem = {0};
	u32 nr_hash_funcs, bitset_bytes;
	struct bpf_bloom_filter *bloom;
	u64 nr_bits, cost;
	int ret;

	if (!bpf_capable())
		return ERR_PTR(-EPERM);

	/* Default to 5 hash functions if map_extra is 0 */
	nr_hash_funcs = attr->map_extra & 0xf;
	if (nr_hash_funcs == 0)
		nr_hash_funcs = 5;

	nr_bits = (u64)attr->max_entries * nr_hash_funcs;
	if (nr_bits == 0 || nr_bits > (1ULL << 32))
		return ERR_PTR(-E2BIG);

	/* Round up to power of two for fast masking */
	nr_bits = roundup_pow_of_two(nr_bits);
	bitset_bytes = BITS_TO_LONGS(nr_bits) * sizeof(unsigned long);
	cost = sizeof(*bloom) + bitset_bytes;

	ret = bpf_map_charge_init(&mem, cost);
	if (ret < 0)
		return ERR_PTR(ret);

	bloom = bpf_map_area_alloc(cost, numa_node);
	if (!bloom) {
		bpf_map_charge_finish(&mem);
		return ERR_PTR(-ENOMEM);
	}

	bpf_map_init_from_attr(&bloom->map, attr);
	bpf_map_charge_move(&bloom->map.memory, &mem);

	bloom->nr_hash_funcs = nr_hash_funcs;
	bloom->bitset_mask = nr_bits - 1;

	if (!(attr->map_flags & BPF_F_ZERO_SEED))
		bloom->hash_seed = get_random_int();

	return &bloom->map;
}

static void bloom_map_free(struct bpf_map *map)
{
	struct bpf_bloom_filter *bloom =
		container_of(map, struct bpf_bloom_filter, map);

	bpf_map_area_free(bloom);
}

static void *bloom_map_lookup_elem(struct bpf_map *map, void *key)
{
	return ERR_PTR(-EOPNOTSUPP);
}

static int bloom_map_update_elem(struct bpf_map *map, void *key,
				 void *value, u64 flags)
{
	return -EOPNOTSUPP;
}

static int bloom_map_alloc_check(union bpf_attr *attr)
{
	if (attr->map_flags & ~BLOOM_CREATE_FLAG_MASK ||
	    !bpf_map_flags_access_ok(attr->map_flags))
		return -EINVAL;

	if (attr->key_size != 0 || attr->value_size == 0 ||
	    attr->max_entries == 0)
		return -EINVAL;

	if (attr->value_size > KMALLOC_MAX_SIZE)
		return -E2BIG;

	/* Only lowest 4 bits of map_extra are used for nr_hash_funcs */
	if (attr->map_extra & ~0xfULL)
		return -EINVAL;

	return 0;
}

const struct bpf_map_ops bloom_filter_map_ops = {
	.map_meta_equal = bpf_map_meta_equal,
	.map_alloc_check = bloom_map_alloc_check,
	.map_alloc = bloom_map_alloc,
	.map_free = bloom_map_free,
	.map_get_next_key = bloom_map_get_next_key,
	.map_push_elem = bloom_map_push_elem,
	.map_peek_elem = bloom_map_peek_elem,
	.map_pop_elem = bloom_map_pop_elem,
	.map_lookup_elem = bloom_map_lookup_elem,
	.map_update_elem = bloom_map_update_elem,
	.map_delete_elem = bloom_map_delete_elem,
};
