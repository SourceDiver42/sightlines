rule Sightlines_tlsh_01ccca34_coinminer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-01ccca34"
        date = "2026-12-25"
        campaign = "tlsh-01ccca34"
        family = "coinminer"
        hash = "10505754ef7318edc785b9cd66471cb1a4a422c3978184102350730df0f3d5fa"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-01ccca34.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "const uint32_t mem_read_latency=((dst==src)&&((inst.y&ScratchpadL3Mask64)>=RANDOMX_SCRATCHPAD_L2))?S" ascii
        $s1 = "const uint32_t workers_mask=((1<<WORKERS_PER_HASH)-1)<<((get_local_id(0)/IDX_WIDTH)*IDX_WIDTH);" ascii
        $s2 = "__global uint2* p0=intermediate_programs+global_index*(INTERMEDIATE_PROGRAM_SIZE/sizeof(uint2));" ascii
        $s3 = "__global uint* p=programs+global_index*(COMPILED_PROGRAM_SIZE/sizeof(uint));" ascii
        $s4 = ".?AV?$_Func_impl_no_alloc@V<lambda_3cd1cb7992056f66fa82e1d88e9080c4>@@_NAEBVAlgorithm@xmrig@@@std@@" ascii
        $s5 = "__local uint32_t execution_plan_buf[RANDOMX_PROGRAM_SIZE*WORKERS_PER_HASH*(32/8)*sizeof(exec_t)/size" ascii
        $s6 = ".?AV?$_Func_impl_no_alloc@V<lambda_b74ea6519df2e53c9a73d0fcda89b41b>@@XAEBV?$GenericValue@U?$UTF8@D@" ascii
        $s7 = "const uint32_t fp_workers_mask=3<<(((sub>>1)<<1)+(get_local_id(0)/IDX_WIDTH)*IDX_WIDTH);" ascii
        $s8 = "} while ((first_available_slot<RANDOMX_PROGRAM_SIZE*WORKERS_PER_HASH)&&(execution_plan[first_availab" ascii
        $s9 = "Scratchpad+=get_group_id(0)*(MEMORY>>4)*WORKSIZE+MEM_CHUNK*get_local_id(0);" ascii
        $s10 = "((__global uint*)(R+19))[0]=(entropy[13]&DatasetExtraItems)*CacheLineSize;" ascii
        $s11 = "const int32_t num_workers=(inst>>NUM_INSTS_OFFSET)&(WORKERS_PER_HASH-1);" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 14999632 and 12 of them
}
