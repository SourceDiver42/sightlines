rule Sightlines_tlsh_178ced58_hajime
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-178ced58"
        date = "2026-12-07"
        campaign = "tlsh-178ced58"
        family = "hajime"
        hash = "92a54457c6146676a2c6d3ac8a17e089d555491603431e03518752b43cc533c4"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-178ced58.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "EFZ|rU8j" ascii
        $s1 = "H@bXGb=?" ascii
        $s2 = "MspMe\"CA" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 3 of them
}
