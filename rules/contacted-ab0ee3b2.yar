rule Sightlines_contacted_ab0ee3b2_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-ab0ee3b2"
        date = "2026-12-02"
        campaign = "contacted-ab0ee3b2"
        family = "mirai"
        hash = "18525c43f31e7c0c4050cd53970c920aacdf5665e7b5e021e489c7eb9d608915"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-ab0ee3b2.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "WARNING: Unsupported flag value(s) of 0x%x in DT_FLAGS_1." ascii
        $s1 = "WARNING: ld.so: invalid GLIBC_TUNABLES value `%.*s' for option `%s': ignored." ascii
        $s2 = "USER-AGENT: Google Chrome/60.0.3112.90 Windows" ascii
        $s3 = "ELFW(R_TYPE)(reloc->r_info) == ELF_MACHINE_JMP_SLOT" ascii
        $s4 = "((unsigned long) chunk2mem (brk) & MALLOC_ALIGN_MASK) == 0" ascii
        $s5 = "info[DT_RELAENT]->d_un.d_val == sizeof (ElfW(Rela))" ascii
        $s6 = "WARNING: ld.so: invalid GLIBC_TUNABLES `%s': ignored." ascii
        $s7 = "info[DT_RELRENT]->d_un.d_val == sizeof (ElfW(Relr))" ascii
        $s8 = "%s: Symbol `%s' causes overflow in R_X86_64_PC32 relocation" ascii
        $s9 = "Self Rep Fucking NeTiS and Thisity 0n Ur FuCkInG FoReHeAd We BiG L33T HaxErS" ascii
        $s10 = "version == NULL || !(flags & DL_LOOKUP_RETURN_NEWEST)" ascii
        $s11 = "ELFW(R_TYPE) (reloc->r_info) == R_X86_64_RELATIVE" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1988112 and 12 of them
}
