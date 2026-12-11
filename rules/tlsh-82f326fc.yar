rule Sightlines_tlsh_82f326fc_silentnet
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-82f326fc"
        date = "2026-12-06"
        campaign = "tlsh-82f326fc"
        family = "silentnet"
        hash = "17a6ab1e0c7ff28fc222e6404b70ebf4ef513daa016caf38ccc91f1866e712ce"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-82f326fc.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "com/larpclient/hud/components/StaffListHud$RowAnim.classPK" ascii
        $s1 = "com/larpclient/hud/HudManager$1.class}R]O" ascii
        $s2 = "com/larpclient/gui/picker/IconListGridModel$EntryCell.classPK" ascii
        $s3 = "com/larpclient/module/impl/BlockEntityEspModule$Cached.classPK" ascii
        $s4 = "com/larpclient/module/impl/StorageEspModule$StorageType.classPK" ascii
        $s5 = "com/larpclient/config/ConfigStore$ImportResult.classPK" ascii
        $s6 = "com/larpclient/suschunk/SusChunkScanner$SignalType.classPK" ascii
        $s7 = "com/larpclient/module/Modules$SusChunkFinderModule.classPK" ascii
        $s8 = "com/larpclient/suschunk/SusChunkScanner$FlagAggregate.classPK" ascii
        $s9 = "com/larpclient/gui/IconPickerScreen$Layout.classPK" ascii
        $s10 = "com/larpclient/render/SusChunkRenderer$ChunkFade.classPK" ascii
        $s11 = "com/larpclient/render/SusChunkRenderer$ZoneFade.classPK" ascii
    condition:
        filesize < 6832212 and 12 of them
}
