rule Sightlines_dotnet_typelib_guid_e1aaa198_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign dotnet_typelib_guid-e1aaa198"
        date = "2026-12-23"
        campaign = "dotnet_typelib_guid-e1aaa198"
        family = ""
        hash = "37b6b400ad895a9129baac3b43e5d01e5c2ccc2a9fa914a0706b51d67ea3284d"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/dotnet_typelib_guid-e1aaa198.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "aR3nbf8dQp2feLmk31.lSfgApatkdxsVcGcrktoFd.resources" ascii
        $s1 = "RegExPatternsDropDownList.DefaultModifiers" wide
        $s2 = "]Regular Expression Pattern to use for validation.  See accompanied regular expression bank..." ascii
        $s3 = "'System.Globalization.DateTimeFormatInfo+" ascii
        $s4 = "lType of comparison to perform with ValueToCompare.  Default is data type checking if DataType is no" ascii
        $s5 = "+System.Globalization.GregorianCalendarTypes" ascii
        $s6 = "2Message to display/return iwhen validation failed." ascii
        $s7 = "_Highest value the control can have.  Remember to set DataType when range is not of type String." ascii
        $s8 = "<Case sensitivity validation works best with String DataType." ascii
        $s9 = "Background GPU process monitor and driver event watcher with silent telemetry collection, overlay re" ascii
        $s10 = "^Lowest value the control can have.  Remember to set DataType when range is not of type String." ascii
        $s11 = "nInitial value doesn't necessarily be empty string.  It might be like [Choose a value] as in a a Dro" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1193984 and 12 of them
}
