rule Sightlines_tlsh_baba9091_purelogsstealer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-baba9091"
        date = "2026-12-10"
        campaign = "tlsh-baba9091"
        family = "purelogsstealer"
        hash = "17d61159d62abfb516c44e4f0119811b209c2985184a9011837b3bf4d7b4662e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-baba9091.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s1 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s2 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s3 = "C356AFF1A01C2B0DA472E584C8E3C8F875B9A24280435D42836A77B19F5A8C18" ascii
        $s4 = "97E613E5A3A47DEC76B7E50D47644B35EA4322F00D594D80D2F1C1F3644F8A4A" ascii
        $s5 = "D5B7247C497788CF0031CEB06E3DF77A45FEF59F1E49633DC7159816D64759B5" ascii
        $s6 = "C61B1941CF756EB7551F7C661743802362728B785ADC22E860D269713DFB01A6" ascii
        $s7 = "4BED3ADC52D4904075F6BBF279EC4ACEDE079533B95E229A29809542EA324A7B" ascii
        $s8 = "7F535673D836D3D77A97DB03EB3D71EA780F44372F5AEBECEBEDD696AAEB8378" ascii
        $s9 = "0E448EF5E5E60630BDDB19388CB6378436E3C65D03DD66DA7C6EBFF563BD857A" ascii
        $s10 = "GetDelegateForFunctionPointer" wide
        $s11 = "lpNumberOfBytesWritten" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
