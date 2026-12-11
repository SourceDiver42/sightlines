rule Sightlines_imphash_90bc4b30_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-90bc4b30"
        date = "2026-12-06"
        campaign = "imphash-90bc4b30"
        family = ""
        hash = "b7bf69cbe707b1c7283ef928eaee335ebd09b07d3036e917ff88621901a6c62c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-90bc4b30.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = " <?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>  <assembly xmlns=\"urn:schemas-microsoft-com" ascii
        $s1 = "PyUnicode_TransformDecimalAndSpaceToASCII" ascii
        $s2 = "PyArg_VaParseTupleAndKeywordsFast_SizeT" ascii
        $s3 = "PyErr_SetExcFromWindowsErrWithUnicodeFilename" ascii
        $s4 = "PyErr_SetFromWindowsErrWithUnicodeFilename" ascii
        $s5 = "PyEval_GetCoroutineOriginTrackingDepth" ascii
        $s6 = "PyEval_SetCoroutineOriginTrackingDepth" ascii
        $s7 = "called `Option::unwrap()` on a `None` value" ascii
        $s8 = "panic in a function that cannot unwind00010203040506070809101112131415161718192021222324252627282930" ascii
        $s9 = "PyType_GetTextSignatureFromInternalDoc" ascii
        $s10 = "PyArg_ParseTupleAndKeywordsFast_SizeT" ascii
        $s11 = "PyErr_SetFromErrnoWithUnicodeFilename" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 37364736 and 12 of them
}
