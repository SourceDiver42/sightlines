rule Sightlines_tlsh_2f9f45f7_wardenstealer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-2f9f45f7"
        date = "2026-12-23"
        campaign = "tlsh-2f9f45f7"
        family = "wardenstealer"
        hash = "0371b2265206832e350a730a3a9da5519e0a7483b94a2602df539a91791a2ec8"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-2f9f45f7.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "ystems IncProductLanguage1033ProductCode{F2E1A623-0FA7-496C-8E08-5EAA65F70C1B}ProductNameEdgeUpdSvcP" ascii
        $s1 = "MinSizeMaxSizeMinDateMaxDateLanguagesInstallUISequenceComponentComponentIdKeyPath{B9BB18B1-5A0F-43C2" ascii
        $s2 = "roductVersion1.0.1{0D8CC7A9-AA1A-417C-87B5-3013575254AD}LaunchConditionSignatureMinVersionMaxVersion" ascii
        $s3 = "-8FC0-E6277C1264BE}ServiceControlEventWaitFeatureFeature_ParentTitleDisplayLevelBinaryDataCustomActi" ascii
        $s4 = "onTypeExtendedTypeRegLocatorMsiFileHashFile_OptionsHashPart1HashPart2HashPart3HashPart4IconAdminExec" ascii
        $s5 = "ShortcutDirectory_TargetHotkeyIcon_IconIndexShowCmdWkDirDisplayResourceDLLDisplayResourceIdDescripti" ascii
        $s6 = "SequenceDiskPromptCabinetVolumeLabelSource#cab1.cabErrorMessageServiceInstallNameDisplayNameServiceT" ascii
        $s7 = "uresPublishProductInstallFinalizeRegistryRootKeyValueAdvtExecuteSequenceActionTextTemplateFeatureCom" ascii
        $s8 = "ponentsFeature_MainC1FileFileNameFileSizeVersionF1note.txtDirectoryDirectory_ParentDefaultDirTARGETD" ascii
        $s9 = "SearchPropertySignature_UpgradeUpgradeCodeVersionMinVersionMaxLanguageAttributesRemoveActionProperty" ascii
        $s10 = "ypeStartTypeErrorControlLoadOrderGroupDependenciesStartNamePasswordArgumentsComponent_DescriptionApp" ascii
        $s11 = "IRSourceDirIniFileDirPropertySectionRemoveFileFileKeyInstallModeRemoveIniFileManufacturerMicrosoft S" ascii
    condition:
        filesize < 1048576 and 8 of them
}
