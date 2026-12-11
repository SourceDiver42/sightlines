rule Sightlines_rich_header_hash_4223d518_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign rich_header_hash-4223d518"
        date = "2026-12-07"
        campaign = "rich_header_hash-4223d518"
        family = ""
        hash = "53fdb653615bf6b4953e28d97a2d0d035a10269329f2eae769512fcf4380237a"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/rich_header_hash-4223d518.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "__m2mep@?_UninitializeDefaultDomain@LanguageSupport@<CrtImplementationDetails>@@$$FCAJPEAX@Z" ascii
        $s1 = "__m2mep@?DoNothing@DefaultDomain@<CrtImplementationDetails>@@$$FCAJPEAX@Z" ascii
        $s2 = "__unep@?_UninitializeDefaultDomain@LanguageSupport@<CrtImplementationDetails>@@$$FCAJPEAX@Z" ascii
        $s3 = "__unep@?DoNothing@DefaultDomain@<CrtImplementationDetails>@@$$FCAJPEAX@Z" ascii
        $s4 = "?_ref_count@AtExitLock@_CPPCLI_IMPL_DETAILS@@$$Q0HA" ascii
        $s5 = "<p>Snap objects to the default drawing.</p>" ascii
        $s6 = "<p>Snap objects to the visible drawing.</p>" ascii
        $s7 = "<p>Snap objects to the small drawing.</p>" ascii
        $s8 = "_CPPCLI_IMPL_DETAILS.AtExitLock.IsInitialized" ascii
        $s9 = "<p>Snap objects to the linked drawing.</p>" ascii
        $s10 = "<p>Snap objects to the locked drawing.</p>" ascii
        $s11 = "<p>Snap objects to the linked margin.</p>" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 6733824 and 12 of them
}
