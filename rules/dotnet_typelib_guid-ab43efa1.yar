rule Sightlines_dotnet_typelib_guid_ab43efa1_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign dotnet_typelib_guid-ab43efa1"
        date = "2026-12-01"
        campaign = "dotnet_typelib_guid-ab43efa1"
        family = ""
        hash = "25c6d5f112cb6501f8ea22530823f4073750d4e942d0aa16802b935bb33dc716"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/dotnet_typelib_guid-ab43efa1.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "qlhcL2erVRJmjZyo2RZ.ttO2tPeaoncGFBYjkI1+xM8BGYqH23r1ojufiFr+Xnk3ndqNoFNZZRJj5u3`1[[System.Object, ms" ascii
        $s1 = "\"!#!$!(')(*(+','.-/-0-21314198:8;8<8=8BAGFHFONQPRPSRTPUPVPWPXPYPZY[Y\\P]P^P_P`PaPbPcPnmompmqmrmsmtmum" wide
        $s2 = "<PrivateImplementationDetails>{D10F07E5-D0E0-400A-8E4F-E3D4F8C2CA5C}" ascii
        $s3 = "RCiaderav.ContractBudget+FindOverduePayments+VB$StateMachine_1_FindLowStockProducts" ascii
        $s4 = "TCiaderav.ContractBudget+FindOverduePayments+VB$StateMachine_4_ValidateEmployeeRecord" ascii
        $s5 = "5Ciaderav.CreditDocument+VB$StateMachine_16_MessageBus" ascii
        $s6 = "<Module>{09D611C0-FB7B-E958-B628-0ADDCF2E3E7D}" ascii
        $s7 = "q1XPAdCbj4GNmYTo2a.1MeYnCxNSL5pfbSV2U" ascii
        $s8 = "This assembly is protected by an unregistered version of Eziriz's \".NET Reactor\"! This assembly won'" wide
        $s9 = "9Ciaderav.ContractBudget+VB$StateMachine_3_ConvertCurrency" ascii
        $s10 = "SJO8kQpp8bluOFuR2P.VClYXwjQ1pRgHckANO" ascii
        $s11 = "ZDonk1FIB0BRsW6An7.jGsRALRxgg1rc7W9Xs" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
