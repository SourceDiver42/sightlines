rule Sightlines_tlsh_0e2e49d6_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-0e2e49d6"
        date = "2026-11-30"
        campaign = "tlsh-0e2e49d6"
        family = ""
        hash = "24c64b424fb32a4642884dd0f42f49811e41b117b2625442dbd2b3b13ca0eee6"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-0e2e49d6.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "p CC (Windows)\"> <xmpMM:DerivedFrom stRef:instanceID=\"xmp.iid:899e2b57-a43b-d647-9323-41ea3680c438\" " ascii
        $s1 = "p CC (Windows)\"> <xmpMM:DerivedFrom stRef:instanceID=\"xmp.iid:8f9355ef-3a2e-f044-b70e-4c47f221b2b1\" " ascii
        $s2 = "p CC (Windows)\"> <xmpMM:DerivedFrom stRef:instanceID=\"xmp.iid:e614fedb-25db-5740-b976-753b5fbc3679\" " ascii
        $s3 = "p CC (Windows)\"> <xmpMM:DerivedFrom stRef:instanceID=\"xmp.iid:e777c167-6c3b-8b45-ba8b-bf8f7256b6c0\" " ascii
        $s4 = "p CC (Windows)\"> <xmpMM:DerivedFrom stRef:instanceID=\"xmp.iid:6dc45cf6-c34f-e34b-a9ec-e44001e82373\" " ascii
        $s5 = "p CC (Windows)\"> <xmpMM:DerivedFrom stRef:instanceID=\"xmp.iid:527f7179-62ac-ab45-8182-1dce9a7722ea\" " ascii
        $s6 = "-com:compatibility.v1\" Id=\"{1f676c76-80e1-4239-95bb-83d0f6d0da78}\"></ms_compatibility:supportedOS><m" ascii
        $s7 = "A722147\" xmpMM:InstanceID=\"xmp.iid:754F24FDC43611EBA0F3E80E8A722147\" xmp:CreatorTool=\"Adobe Photosho" ascii
        $s8 = "9EF7781\" xmpMM:InstanceID=\"xmp.iid:4307CEF5C43611EBAC93D939A9EF7781\" xmp:CreatorTool=\"Adobe Photosho" ascii
        $s9 = "4955B7A\" xmpMM:InstanceID=\"xmp.iid:7BE8A296C43711EB8166B4FB14955B7A\" xmp:CreatorTool=\"Adobe Photosho" ascii
        $s10 = "460155F\" xmpMM:InstanceID=\"xmp.iid:91A4FA0FC43711EB8B9BAF848460155F\" xmp:CreatorTool=\"Adobe Photosho" ascii
        $s11 = "p CC (Windows)\"> <xmpMM:DerivedFrom stRef:instanceID=\"xmp.iid:9ed5958a-829f-8d41-819e-bb85dbea462c\" " ascii
    condition:
        filesize < 8081408 and 12 of them
}
