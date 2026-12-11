rule Sightlines_tlsh_9d371fe7_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-9d371fe7"
        date = "2026-12-10"
        campaign = "tlsh-9d371fe7"
        family = ""
        hash = "06aad1df313120be98c8c959af8c55fae8805881c7a59db00c026a3501854f45"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-9d371fe7.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "$Id: qmath.h,v 1.1 2004/01/15 19:50:35 jonbennett Exp $" ascii
        $s1 = "this version of PCRE is not compiled with PCRE_UTF8 support" ascii
        $s2 = "octal value is greater than \\377 (not in UTF-8 mode)" ascii
        $s3 = "this version of PCRE is not compiled with PCRE_UCP support" ascii
        $s4 = "This is a compiled AutoIt script. AV researchers please email avsupport@autoitscript.com for support" ascii
        $s5 = "Invalid characters behind Object assignment !" wide
        $s6 = "character value in \\x{...} sequence is too large" ascii
        $s7 = "First parameter must be of type 'Object'." wide
        $s8 = "operand of unlimited repeat could match the empty string" ascii
        $s9 = "HMicrosoft Visual C++ Runtime Library" wide
        $s10 = "Can't install a new Errorhandler when one is still active." wide
        $s11 = "Failed to create the Event Object." wide
    condition:
        uint16(0) == 0x5A4D and filesize < 1761360 and 12 of them
}
