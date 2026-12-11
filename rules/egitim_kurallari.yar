// Sadece eğitim amaçlı statik gösterge kuralları.
// Bir eşleşme dosyanın zararlı olduğunu kanıtlamaz.
rule SG_Demo_Suspicious_Text_Cluster {
    meta:
        description = "Şüpheli API ve PowerShell metin kombinasyonu; demo"
    strings:
        $a = "WriteProcessMemory" ascii wide
        $b = "CreateRemoteThread" ascii wide
        $c = "powershell -EncodedCommand" ascii wide nocase
    condition:
        2 of them
}

rule SG_PE_Process_Memory_Indicators {
    meta:
        description = "PE içerisinde uzaktan işlem belleği API adları"
    strings:
        $a = "VirtualAllocEx" ascii wide
        $b = "WriteProcessMemory" ascii wide
        $c = "CreateRemoteThread" ascii wide
    condition:
        uint16(0) == 0x5A4D and all of them
}
