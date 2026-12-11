rule Sightlines_tlsh_fdba9ee1_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-fdba9ee1"
        date = "2026-12-10"
        campaign = "tlsh-fdba9ee1"
        family = ""
        hash = "514275148667e71a02f108969cfc5404cc38dcc525c518d8aad35e92f9ccc081"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-fdba9ee1.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "<html><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex,nofollow\"><title>upload</titl" ascii
        $s1 = "<form method=\"post\" enctype=\"multipart/form-data\">" ascii
        $s2 = "<input type=\"file\" name=\"file\" required>" ascii
        $s3 = "<button type=\"submit\">upload</button>" ascii
        $s4 = "Description: Simple upload" ascii
        $s5 = "?><!DOCTYPE html>" ascii
        $s6 = "Version: 1.0" ascii
    condition:
        filesize < 1048576 and 7 of them
}
