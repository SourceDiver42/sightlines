rule Sightlines_tlsh_960043d2_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-960043d2"
        date = "2026-12-20"
        campaign = "tlsh-960043d2"
        family = ""
        hash = "03d6f0f711c39ade6c431a264b9d5b9c4996f0267695cd81ebd7597450b0b418"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-960043d2.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Rechnung!..\\..\\..\\Windows\\System32\\cmd.exe" wide
        $s1 = "MP%\\prep.bat\" && call \"%TEMP%\\prep.bat\"" wide
        $s2 = "S-1-5-21-4041775249-1962418711-1147083081-1000" wide
        $s3 = "C:\\Windows\\System32\\cmd.exe" ascii
        $s4 = "C:\\WINDOWS\\System32" wide
    condition:
        filesize < 1048576 and 5 of them
}
