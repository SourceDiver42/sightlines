rule Sightlines_tlsh_597cb547_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-597cb547"
        date = "2026-12-04"
        campaign = "tlsh-597cb547"
        family = ""
        hash = "2589047641aec62e07dbe3107dfbcb18ef803353c39fccde34183a7fd5526aad"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-597cb547.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "'&%$#\"! /.-,+*)(76543210?>=<;:98GFEDCBA@ONMLKJIHWVUTSRQP_^]\\[ZYXgfedcba`onmlkjihwvutsrqp" ascii
        $s1 = "~}|{zyxCBA@GFEDKJIHONMLSRQPWVUT[ZYX_^]\\cba`gfedkjihonmlsrqpwvut{zyx" ascii
        $s2 = "!(stream->flags & UV_HANDLE_BLOCKING_WRITES)" ascii
        $s3 = "pciobj->type == HWLOC_OBJ_PCI_DEVICE || (pciobj->type == HWLOC_OBJ_BRIDGE && pciobj->attr->bridge.up" ascii
        $s4 = "(unsigned) obj->type < HWLOC_OBJ_TYPE_MAX" ascii
        $s5 = "hwloc: Failed to recognize HWLOC_CPUKINDS_RANKING value %s" ascii
        $s6 = "obj->attr->bridge.downstream_type == HWLOC_OBJ_BRIDGE_PCI" ascii
        $s7 = "hwloc/pci: Ignoring HWLOC_PCI_LOCALITY file `%s' too large (%lu bytes)" ascii
        $s8 = "!(handle->flags & UV_HANDLE_UDP_PROCESSING)" ascii
        $s9 = "topology->type_filter[HWLOC_OBJ_GROUP] != HWLOC_TYPE_FILTER_KEEP_ALL" ascii
        $s10 = "hwloc__obj_type_is_normal(type) || type == HWLOC_OBJ_NUMANODE" ascii
        $s11 = "obj->attr->cache.type == HWLOC_OBJ_CACHE_DATA || obj->attr->cache.type == HWLOC_OBJ_CACHE_UNIFIED" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 20248192 and 4 of them
}
