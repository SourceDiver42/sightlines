rule Sightlines_tlsh_c362ade7_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-c362ade7"
        date = "2026-12-08"
        campaign = "tlsh-c362ade7"
        family = ""
        hash = "004e0ed1ba46670f364cfdea540afce821fbaecd3a7e955a13f2e2ac61a26d1a"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-c362ade7.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "const ENV = process.env.NODE_ENV || 'development';" ascii
        $s1 = "    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });" ascii
        $s2 = "  ensureDir(path.join(state.root, '.tmp'));" ascii
        $s3 = "  state.env = opts.env || process.env.NODE_ENV || state.env;" ascii
        $s4 = "  state.root = opts.root || process.cwd();" ascii
        $s5 = "const path = require('path');" ascii
        $s6 = "  if (state.ready) return state;" ascii
        $s7 = "const ROOT = process.cwd();" ascii
        $s8 = "const fs = require('fs');" ascii
        $s9 = "function ensureDir(dir) {" ascii
        $s10 = "function init(options) {" ascii
        $s11 = "  state.ready = true;" ascii
    condition:
        filesize < 1048576 and 12 of them
}
