rule Sightlines_tlsh_22206437_agenttesla
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-22206437"
        date = "2026-12-09"
        campaign = "tlsh-22206437"
        family = "agenttesla"
        hash = "30eed7cc22eca8d8e9bdbc77413b05a1a3b5f18426c153f084981fde111bd4cc"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-22206437.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = " \"$&(*,.02468:<>@BDFHJLNPRTVXZ\\^`bdfhjlnprtvxz|~" ascii
        $s1 = "      <activeCodePage xmlns=\"http://schemas.microsoft.com/SMI/2019/WindowsSettings\">UTF-8</activeCod" ascii
        $s2 = "Reserving %zd bytes (%.3f mb) for GC bookkeeping failed" ascii
        $s3 = "System.Text.Json.JsonSerializer.IsReflectionEnabledByDefault" ascii
        $s4 = "System.Linq.Expressions.CanEmitObjectArrayDelegate" ascii
        $s5 = "Committing %zd bytes (%.3f mb) for GC bookkeeping element#%d failed" ascii
        $s6 = "System.ComponentModel.TypeConverter.EnableUnsafeBinaryFormatterInDesigntimeLicenseContextSerializati" ascii
        $s7 = "Exception Info: Message:ApplicatCoreCLR Version:" wide
        $s8 = "Process is terminating due to StackOverflowException." ascii
        $s9 = "InternalHijack: TgtThread = %llx, IP = %p" ascii
        $s10 = "Lock_Enter_WaiterCountOverflow_OutOfMemoryException" wide
        $s11 = "System.Threading.Lock.AdaptiveSpinPeriod" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 3773068 and 12 of them
}
