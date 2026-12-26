rule Sightlines_tlsh_ad0b127f_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-ad0b127f"
        date = "2026-12-11"
        campaign = "tlsh-ad0b127f"
        family = "mirai"
        hash = "256bff40e010a5aa18a9bc424a76a6672ac37d48a7e9f4e72d5dfb1f71c3a67a"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-ad0b127f.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "WARNING: Unsupported flag value(s) of 0x%x in DT_FLAGS_1." ascii
        $s1 = "ELFW(R_TYPE)(reloc->r_info) == ELF_MACHINE_JMP_SLOT" ascii
        $s2 = "((unsigned long) chunk2mem (brk) & MALLOC_ALIGN_MASK) == 0" ascii
        $s3 = "info[DT_RELAENT]->d_un.d_val == sizeof (ElfW(Rela))" ascii
        $s4 = "version == NULL || !(flags & DL_LOOKUP_RETURN_NEWEST)" ascii
        $s5 = "(char *) chunk2mem (p) + 2 * CHUNK_HDR_SZ <= paligned_mem" ascii
        $s6 = "conf->nameserver_list[i]->sa_family == AF_INET6" ascii
        $s7 = "_dl_debug_update (args.nsid)->r_state == RT_CONSISTENT" ascii
        $s8 = "chunksize_nomask (p) == (0 | PREV_INUSE)" ascii
        $s9 = "robust || (oldval & FUTEX_OWNER_DIED) == 0" ascii
        $s10 = "_dl_debug_update (args->nsid)->r_state == RT_CONSISTENT" ascii
        $s11 = "e != EDEADLK || (kind != PTHREAD_MUTEX_ERRORCHECK_NP && kind != PTHREAD_MUTEX_RECURSIVE_NP)" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 2582944 and 12 of them
}
