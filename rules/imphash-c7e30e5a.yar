rule Sightlines_imphash_c7e30e5a_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-c7e30e5a"
        date = "2026-11-30"
        campaign = "imphash-c7e30e5a"
        family = ""
        hash = "08367d4929dfab5458a9259aa93cdf67b434614c3e73fbe0fec8307c0b46c865"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-c7e30e5a.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "6.TList`1.Pack[1]$0$Intf<Setup.ScriptDlg.TDownloadFile>`'@" ascii
        $s1 = "6@TList`1.Pack[1]$ActRec<Setup.ScriptDlg.TDownloadFile>" ascii
        $s2 = "function DownloadTemporaryFile(const Url, BaseName, RequiredSHA256OfFile: String; const OnDownloadPr" ascii
        $s3 = "        <dpiAware xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\">true</dpiAware>" ascii
        $s4 = "?TObjectDictionary<Winapi.Windows.HWND,Vcl.Themes.TSysStyleHook>M" ascii
        $s5 = "`TEnumerable<System.Generics.Collections.TPair<Winapi.Windows.HWND,Vcl.Themes.TChildControlInfo>>'" ascii
        $s6 = "=TWizardForm.PrepareToInstall.DownloadArchivesToExtract$0$Intf`'@" ascii
        $s7 = "\\TEnumerable<System.Generics.Collections.TPair<Winapi.Windows.HWND,Vcl.Themes.TSysStyleHook>>'" ascii
        $s8 = "LTDictionary<Winapi.Windows.HWND,Vcl.Themes.TChildControlInfo>.TKeyEnumerator;" ascii
        $s9 = "function DownloadTemporaryFileWithISSigVerify(const Url, ISSigUrl, BaseName: String; const AllowedKe" ascii
        $s10 = "CTObjectDictionary<Winapi.Windows.HWND,Vcl.Themes.TChildControlInfo>M" ascii
        $s11 = "`TEnumerator<System.Generics.Collections.TPair<Winapi.Windows.HWND,Vcl.Themes.TChildControlInfo>>(" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 7511040 and 12 of them
}
