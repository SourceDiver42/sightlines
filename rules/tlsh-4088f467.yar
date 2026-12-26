rule Sightlines_tlsh_4088f467_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-4088f467"
        date = "2026-12-25"
        campaign = "tlsh-4088f467"
        family = ""
        hash = "71a4be1aa4c5153d154fef82539396f2bfd95489791ceed4b7cd68d0b939736e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-4088f467.json"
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
