rule Sightlines_tlsh_0d7ece95_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-0d7ece95"
        date = "2026-12-09"
        campaign = "tlsh-0d7ece95"
        family = ""
        hash = "09e4d4036597d7ee92289645814424b01a0098270c0e39dd1f95f1c8675b8759"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-0d7ece95.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "272A582D16LaunchGUP\"[PYREFOLDER]pythonw.exe\" \"[SCRIPTFOLDER]start.py\"pyrefINSTALLFOLDERscriptsLocalA" ascii
        $s1 = "geList of decimal language Ids, comma-separated if more thanBCC523cmpE1B8376DDE2604D21CD3DF28D1D8946" ascii
        $s2 = "CE391A-C13C-475C-9398-B2713CD21670}filCD5C8000F9641715DB16597BC6NameTableTypeColumnIdentifier_Valida" ascii
        $s3 = "ctMainComponent{0109B907-677C-48A1-BC7B-ADA9F4CDC8C8}SCRIPTFOLDERreg331DACAF589E558C4309643268652C76" ascii
        $s4 = "ta.pyd67ghxmem.dll|vcruntime140.dll14.51.36247.0u9vnrhdl.dll|vcruntime140_1.dllwinsound.pyd_asyncio." ascii
        $s5 = "Windows Installer XML Toolset (3.14.0.8606)" ascii
        $s6 = "me;Paths;AnyPath;WildCardFilename;RegPath;CustomSource;Property;Cabinet;Shortcut;FormattedSDDLText;I" ascii
        $s7 = "thon314.zipyo5d4yzg._pt|python314._pthpythonw.exeselect.pydsqlite3.dll3.50.4.0plygv6ah.pyd|unicodeda" ascii
        $s8 = "9B}Software\\FactAu\\FactAuthInstalled#1RemoveScriptsFolderRemoveInstallFolder" ascii
        $s9 = "yx1u1yydl.dll|libcrypto-3.dll3.5.7.01033libffi-8.dlllibssl-3.dllvpziyxu4.dll|libtommath.dllLICENSE.t" ascii
        $s10 = "Action' state associated with the component.KeyPathFile;Registry;ODBCDataSourceEither the primary ke" ascii
        $s11 = "tionValueNPropertyId_SummaryInformationDescriptionSetCategoryKeyTableMaxValueNullableKeyColumnMinVal" ascii
    condition:
        filesize < 28712960 and 12 of them
}
