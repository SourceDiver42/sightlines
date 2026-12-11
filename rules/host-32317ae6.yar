rule Sightlines_host_32317ae6_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-32317ae6"
        date = "2026-12-10"
        campaign = "host-32317ae6"
        family = ""
        hash = "0a95bc57c6c6607da859cf65b2d125f88737f64ea8aa5def6bf48fa6d77b2ec0"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-32317ae6.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "<div\\s+class=\"tgme_page_description\"\\s+dir=\"auto\">([^<]+)<\\/div>" ascii
        $s1 = "regex_error(error_badrepeat): One of *?+{ was not preceded by a valid regular expression." ascii
        $s2 = "regex_error(error_brack): The expression contained mismatched [ and ]." ascii
        $s3 = "regex_error(error_range): The expression contained an invalid character range, such as [b-a] in most" ascii
        $s4 = "regex_error(error_complexity): The complexity of an attempted match against a regular expression exc" ascii
        $s5 = "regex_error(error_brace): The expression contained mismatched { and }." ascii
        $s6 = "regex_error(error_ctype): The expression contained an invalid character class name." ascii
        $s7 = "regex_error(error_backref): The expression contained an invalid back reference." ascii
        $s8 = "regex_error(error_stack): There was insufficient memory to determine whether the regular expression " ascii
        $s9 = "regex_error(error_badbrace): The expression contained an invalid range in a {} expression." ascii
        $s10 = "regex_error(error_paren): The expression contained mismatched ( and )." ascii
        $s11 = "regex_error(error_collate): The expression contained an invalid collating element name." ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 8420352 and 12 of them
}
