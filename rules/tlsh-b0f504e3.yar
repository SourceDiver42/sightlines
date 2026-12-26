rule Sightlines_tlsh_b0f504e3_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-b0f504e3"
        date = "2026-12-20"
        campaign = "tlsh-b0f504e3"
        family = ""
        hash = "02e44eca4eeefa7d0c8f3d0abebdabddb451160f7c19f5bafab31b2f035b3ed2"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-b0f504e3.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\"" ascii
        $s1 = "d.googlesource.com/toolchain/llvm-project d8003a456d14a3deb8054cdaa529ffbf02d9b262)" ascii
        $s2 = "><rdf:Description rdf:about=\"uuid:faf5bdd5-ba3d-11da-ad31-d33d75182f1b\" xmlns:exif=\"http://ns.adobe." ascii
        $s3 = "Android (12285214, based on r522817b) clang version 18.0.2 (https://android.googlesource.com/toolcha" ascii
        $s4 = "Android (12285214, +pgo, +bolt, +lto, +mlgo, based on r522817b) clang version 18.0.2 (https://androi" ascii
        $s5 = "11RtlOverlay.Widget.AppCompat.Search.DropDown.Icon2" ascii
        $s6 = "11RtlOverlay.Widget.AppCompat.Search.DropDown.Query" ascii
        $s7 = "66RtlOverlay.Widget.AppCompat.PopupMenuItem.SubmenuArrow" ascii
        $s8 = "00RtlOverlay.Widget.AppCompat.Search.DropDown.Text" ascii
        $s9 = "<<Widget.MaterialComponents.TimePicker.Display.TextInputLayout" ascii
        $s10 = "GGWidget.MaterialComponents.TextInputLayout.FilledBox.ExposedDropdownMenu" ascii
        $s11 = "11RtlOverlay.Widget.AppCompat.Search.DropDown.Icon1" ascii
    condition:
        filesize < 23087656 and 12 of them
}
