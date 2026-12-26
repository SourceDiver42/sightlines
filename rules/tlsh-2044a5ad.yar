rule Sightlines_tlsh_2044a5ad_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-2044a5ad"
        date = "2026-12-23"
        campaign = "tlsh-2044a5ad"
        family = ""
        hash = "01bd55623c82791f79b3a0f906cf274f30c76e5f9e817112862a335bb2ba1588"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-2044a5ad.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "      const pack = JSON.parse(inflateRawSync(Buffer.from(PRESET_GRAMMAR, 'base64')).toString('utf-8'" ascii
        $s1 = "  return SUPPORTED_MODULE_KINDS.has(normalized) ? normalized : 'bundler';" ascii
        $s2 = "    rulesEvaluated: Object.keys(DEFAULT_RULE_MATRIX).length," ascii
        $s3 = "  for (const [optionName, meta] of Object.entries(DEFAULT_RULE_MATRIX)) {" ascii
        $s4 = "const DEFAULT_RULE_MATRIX = Object.freeze({" ascii
        $s5 = "  skipLibCheck: { id: 'TS008', severity: 'info', category: 'compile-latency', weight: 3 }," ascii
        $s6 = "  verbatimModuleSyntax: { id: 'TS003', severity: 'warn', category: 'module-boundary', weight: 8 }," ascii
        $s7 = "  noUncheckedIndexedAccess: { id: 'TS005', severity: 'warn', category: 'bounds-safety', weight: 7 }," ascii
        $s8 = "  isolatedModules: { id: 'TS004', severity: 'info', category: 'bundler-compat', weight: 6 }," ascii
        $s9 = "  moduleDetectionForce: { id: 'TS007', severity: 'info', category: 'esm-graph', weight: 4 }," ascii
        $s10 = "  noImplicitAny: { id: 'TS002', severity: 'error', category: 'type-safety', weight: 10 }," ascii
        $s11 = "const __filename = fileURLToPath(import.meta.url);" ascii
    condition:
        filesize < 1048576 and 12 of them
}
