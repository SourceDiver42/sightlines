rule Sightlines_tlsh_429efd3d_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-429efd3d"
        date = "2026-12-20"
        campaign = "tlsh-429efd3d"
        family = ""
        hash = "3098fe4a78ff92629105dae60bd3860526e112d3321fdaa4c5515d46a77f1824"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-429efd3d.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "com/sun/jna/win32/W32APITypeMapper$1.classPK" ascii
        $s1 = "com/sun/jna/win32/W32APITypeMapper$2.classPK" ascii
        $s2 = "com/sun/jna/Callback$UncaughtExceptionHandler.classPK" ascii
        $s3 = "com/sun/jna/Structure$FFIType$size_t.classPK" ascii
        $s4 = "com/sun/jna/Function$NativeMappedArray.classPK" ascii
        $s5 = "com/sun/jna/ELFAnalyser$ArmAeabiAttributesTag$ParameterType.classPK" ascii
        $s6 = "com/sun/jna/ELFAnalyser$ELFSectionHeaderEntry.classPK" ascii
        $s7 = "com/sun/jna/ELFAnalyser$ArmAeabiAttributesTag.classPK" ascii
        $s8 = "com/sun/jna/ELFAnalyser$ELFSectionHeaders.classPK" ascii
        $s9 = "com/sun/jna/Library$Handler$FunctionInfo.classPK" ascii
        $s10 = "com/sun/jna/CallbackReference$NativeFunctionHandler.classPK" ascii
        $s11 = "com/sun/jna/win32/W32APIOptions$1.classPK" ascii
    condition:
        filesize < 3872396 and 12 of them
}
