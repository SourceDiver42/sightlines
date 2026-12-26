rule Sightlines_tlsh_dfd9586f_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-dfd9586f"
        date = "2026-11-30"
        campaign = "tlsh-dfd9586f"
        family = ""
        hash = "df123c0e20c6f2dbe21595d8ddf08fc5eef8607aaf4f10c86e80b84a7d0c846b"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-dfd9586f.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "          p.write64(offsets.CFNetwork__gConstantCFStringValueTable + 0x10n, offsets.HOMEUI_cstring);" ascii
        $s1 = "          p.write64(TextToSpeech_CFBundle + 0x68n, offsets.CFNetwork__gConstantCFStringValueTable);" ascii
        $s2 = "          await loadObjcClass(offsets.AVFAudio__OBJC_CLASS__AVSpeechSynthesisProviderRequest);" ascii
        $s3 = "          p.write64(offsets.CFNetwork__gConstantCFStringValueTable + 0x10n, offsets.libARI_cstring);" ascii
        $s4 = "          p.write64(offsets.CFNetwork__gConstantCFStringValueTable + 0x10n, offsets.libGPUCompilerIm" ascii
        $s5 = "          p.write64(offsets.WebCore__softLinkDDDFAScannerFirstResultInUnicharArray, paciza_invoker);" ascii
        $s6 = "          p.write64(offsets.CFNetwork__gConstantCFStringValueTable + 0x18n, 0x15n);" ascii
        $s7 = "          p.write64(offsets.CFNetwork__gConstantCFStringValueTable + 0x18n, 0x3bn);" ascii
        $s8 = "          p.write64(offsets.CFNetwork__gConstantCFStringValueTable + 0x18n, 0x5bn);" ascii
        $s9 = "dioUnit, offsets.AVFAudio__OBJC_CLASS__AVSpeechSynthesisMarker];" ascii
        $s10 = "          ASSERT_NOT_REACHED(`Encoder.argumentAlignment(): unexpected type name: ${arg.type}`);" ascii
        $s11 = "    let req = Object.entries(obj).map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}" ascii
    condition:
        filesize < 1048576 and 12 of them
}
