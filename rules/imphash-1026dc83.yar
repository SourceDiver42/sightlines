rule Sightlines_imphash_1026dc83_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-1026dc83"
        date = "2026-12-22"
        campaign = "imphash-1026dc83"
        family = ""
        hash = "0695fcfdb895cfc9c843e59bb6943d17f6b57c670af51a6e1aa37560a1c7f6a8"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-1026dc83.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = ".?AVCLockedSequentialInStreamMT@N7z@NArchive@@" ascii
        $s1 = ".?AUICompressGetInStreamProcessedSize2@@" ascii
        $s2 = ".?AUICompressGetInStreamProcessedSize@@" ascii
        $s3 = ".?AVCDecoder@NArm64@NBranch@NCompress@@" ascii
        $s4 = ".?AVCFolderOutStream@N7z@NArchive@@" ascii
        $s5 = "Copyright (c) 1999-2023 Igor Pavlov" wide
        $s6 = ".?AVCLockedInStream@N7z@NArchive@@" ascii
        $s7 = ".?AVCModalDialog@NControl@NWindows@@" ascii
        $s8 = ".?AUIArchiveOpenSetSubArchiveName@@" ascii
        $s9 = ".?AUICompressSetDecoderProperties2@@" ascii
        $s10 = ".?AUIArchiveOpenVolumeCallback@@" ascii
        $s11 = ".?AVCCommonMethodProps@NArchive@@" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 17684176 and 12 of them
}
