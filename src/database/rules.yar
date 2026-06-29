rule Suspicious_Strings {
    strings:
        $s1 = "powershell -enc" nocase
        $s2 = "CreateRemoteThread" ascii
        $s3 = "WScript.Shell" nocase
        $s4 = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" // Added EICAR Test String
    
    condition:
        1 of ($s*) // Trigger on ANY single suspicious string
}

rule Hidden_Executable {
    condition:
        uint16(0) == 0x5A4D and // MZ Header
        extension != ".exe" and extension != ".dll" // Note: Check if your dissector supports 'extension' module
}

