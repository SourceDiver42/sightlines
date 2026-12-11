rule Sightlines_tlsh_c54cd519_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-c54cd519"
        date = "2026-12-08"
        campaign = "tlsh-c54cd519"
        family = ""
        hash = "15b7548842fce12986698b97f9c88205f7bea3440e2c2cc7956ab5934fa3cfa3"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-c54cd519.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "const EXAMPLE_OR_INTERNAL = /@(example\\.(com|org|net)|test\\.com|localhost|w3\\.org|schema\\.org)$/i;" ascii
        $s1 = "  return scored.map((x) => x.email).slice(0, MAX_MERGED_EMAILS);" ascii
        $s2 = "  const emails = scored.map((x) => x.email).slice(0, MAX_MERGED_EMAILS);" ascii
        $s3 = "    (process.env.NODE_ENV === 'development' || process.env.DEBUG_EMAIL_PARSER === '1')) ||" ascii
        $s4 = "/** Reject regex false-positives from minified HTML (e.g. ib@ep.n6r, 5q@x.asp). */" ascii
        $s5 = "  return JUNK_VENDOR_EMAIL_HOST.test(h);" ascii
        $s6 = "  extractEmailsFromText(lsidRaw, st, relaxed ? { googleResolve: true } : undefined).forEach((em) =>" ascii
        $s7 = "  if (EXAMPLE_OR_INTERNAL.test(e)) return -800;" ascii
        $s8 = "    extractEmailsFromText(p, st, relaxed ? { googleResolve: true } : undefined).forEach((em) =>" ascii
        $s9 = "    collectEmailsFromLsidValue(String(googleAuth[key]), intoSet, stats, opts);" ascii
        $s10 = "  return [...pool].sort((a, b) => scoreEmailCandidate(b) - scoreEmailCandidate(a))[0];" ascii
        $s11 = "    extractEmailsFromText(dec, st, relaxed ? { googleResolve: true } : undefined).forEach((em) =>" ascii
    condition:
        filesize < 1048576 and 12 of them
}
