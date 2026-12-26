rule Sightlines_tlsh_91b58dd9_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-91b58dd9"
        date = "2026-12-04"
        campaign = "tlsh-91b58dd9"
        family = ""
        hash = "24c2f22d6fb0bc80f582eb43c3a191b38977ec73fc78ab9f1b1de40c550da95f"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-91b58dd9.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "leXaml\" xmlns:i=\"http://www.w3.org/2001/XMLSchema-instance\"><ClassToResourcePathIndex xmlns:a=\"http:" ascii
        $s1 = "<AvaloniaResourceXamlInfo xmlns=\"http://schemas.datacontract.org/2004/07/Avalonia.Markup.Xaml.Portab" ascii
        $s2 = "//schemas.microsoft.com/2003/10/Serialization/Arrays\"><a:KeyValueOfstringstring><a:Key>Avalonia.Dial" ascii
        $s3 = "ersion 2.0http://www.apache.org/licenses/LICENSE-2.0RobotoLight" wide
        $s4 = "Copyright 2011 Google Inc. All Rights Reserved.Roboto LightRegularVersion 2.137; 2017Roboto-LightRob" wide
        $s5 = "TAvalonia.Dialogs.Internal.ManagedFileChooserViewModel+<OnSelectionChangedAsync>d__65" ascii
        $s6 = "<CustomVolumeInfoProvider>k__BackingField" ascii
        $s7 = "g></ClassToResourcePathIndex></AvaloniaResourceXamlInfo>" ascii
        $s8 = "System.Collections.Generic.IEnumerator`1<System.Object>.MoveNext" ascii
        $s9 = "Avalonia.Markup.Xaml.IRootObjectProvider.get_RootObject" ascii
        $s10 = "Avalonia.Markup.Xaml.IProvideValueTarget.get_TargetObject" ascii
        $s11 = "RepositoryUrl'https://github.com/AvaloniaUI/Avalonia/" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
