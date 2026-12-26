rule Sightlines_tlsh_fdba9ee1_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-fdba9ee1"
        date = "2026-12-20"
        campaign = "tlsh-fdba9ee1"
        family = ""
        hash = "0bc0570152ab319c3b1cc6e4b383a417b2052d4c306d6cd9f58140ec86a348f4"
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
