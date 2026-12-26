rule Sightlines_imphash_2a663a8e_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-2a663a8e"
        date = "2026-12-03"
        campaign = "imphash-2a663a8e"
        family = ""
        hash = "1bedaf8f771d8a6d102879729ef1212005fc502dd1c1f799f665e90b143f3adf"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-2a663a8e.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "$LuaVersion: Lua 5.5.1  Copyright (C) 1994-2026 Lua.org, PUC-Rio $$LuaAuthors: R. Ierusalimschy, L. " ascii
        $s1 = "invalid value (%s) at index %I in table for 'concat'" ascii
        $s2 = "<goto %s> at line %d jumps into the scope of '%s'" ascii
        $s3 = "bad 'for' %s (number expected, got %s)" ascii
        $s4 = ".__crt_strtox::floating_point_value::as_float" wide
        $s5 = "multiple to-be-closed variables in local list" ascii
        $s6 = "%s is global when accessing variable '%s'" ascii
        $s7 = "attempt to assign to const variable '%s'" ascii
        $s8 = "specifier '%%q' cannot have modifiers" ascii
        $s9 = "invalid conversion specification: '%s'" ascii
        $s10 = "variable '%s' got a non-closable value" ascii
        $s11 = "global variables cannot be to-be-closed" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2812928 and 12 of them
}
