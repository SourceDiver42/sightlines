rule Sightlines_tlsh_7e06a291_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-7e06a291"
        date = "2026-12-08"
        campaign = "tlsh-7e06a291"
        family = ""
        hash = "1ad7308f1187a44187df751738aa20f8e54d87efca6e0a59d23f77f9e64822f0"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-7e06a291.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "const ENV = process.env.NODE_ENV || 'development';" ascii
        $s1 = "    if (partial.env != null) config.env = String(partial.env);" ascii
        $s2 = "    if (partial.root != null) config.root = String(partial.root);" ascii
        $s3 = "function mergeConfig(partial) {" ascii
        $s4 = "  debug: ENV !== 'production'," ascii
        $s5 = "const ROOT = process.cwd();" ascii
        $s6 = "function bootstrap(options) {" ascii
        $s7 = "  return bootstrap(options);" ascii
        $s8 = "  mergeConfig(options);" ascii
        $s9 = "function init(options) {" ascii
        $s10 = "  bootstrapped: false," ascii
        $s11 = "const runtime = {" ascii
    condition:
        filesize < 1048576 and 12 of them
}
