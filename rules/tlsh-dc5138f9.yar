rule Sightlines_tlsh_dc5138f9_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-dc5138f9"
        date = "2026-12-24"
        campaign = "tlsh-dc5138f9"
        family = ""
        hash = "01b5938d7417c45345150d376aacbf2653aed8b5ace9e63380abf49a16af7686"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-dc5138f9.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "    If Err.Number = 0 Then" ascii
        $s1 = "        On Error Resume Next" ascii
        $s2 = "    On Error GoTo 0" ascii
        $s3 = "Option Explicit" ascii
        $s4 = "    Randomize" ascii
    condition:
        filesize < 1650466 and 5 of them
}
