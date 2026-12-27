rule MacOS_Credential_Stealer_Indicators {
    meta:
        description = "Detects macOS Keychain, browser credential, or SSH key stealer commands"
        severity = "critical"
        target_data = "Keychain / SSH / Browser Credentials"
    strings:
        $kc1 = "find-generic-password" nocase
        $kc2 = "find-internet-password" nocase
        $kc3 = "login.keychain-db" nocase
        $ssh1 = ".ssh/id_rsa" nocase
        $ssh2 = ".ssh/id_ed25519" nocase
        $br1 = "Google/Chrome/Default/Login Data" nocase
        $br2 = "Cookies.binarycookies" nocase
        $amos = "osascript" nocase
        $exf1 = "curl" nocase
        $exf2 = "wget" nocase
        $exf3 = "webhook" nocase
    condition:
        (any of ($kc*, $ssh*, $br*)) and (any of ($exf*) or $amos)
}

rule Office_Macro_AutoExec_Dropper {
    meta:
        description = "Detects VBA macro auto-execution combined with shell execution"
        severity = "critical"
        target_data = "Arbitrary Command Execution via Office Macro"
    strings:
        $a1 = "AutoOpen" nocase
        $a2 = "Document_Open" nocase
        $a3 = "Workbook_Open" nocase
        $a4 = "Auto_Open" nocase
        $e1 = "MacScript" nocase
        $e2 = "Shell(" nocase
        $e3 = "WScript.Shell" nocase
        $e4 = "powershell" nocase
        $e5 = "/bin/sh" nocase
        $e6 = "/bin/bash" nocase
    condition:
        any of ($a*) and any of ($e*)
}

rule PDF_Active_Exploit_Or_Launch {
    meta:
        description = "Detects PDF active JavaScript, Launch, or SubmitForm actions"
        severity = "high"
        target_data = "PDF Active Content / Exfiltration"
    strings:
        $pdf = "%PDF-"
        $js1 = "/JavaScript"
        $js2 = "/JS"
        $act1 = "/OpenAction"
        $act2 = "/Launch"
        $act3 = "/SubmitForm"
    condition:
        $pdf at 0 and (any of ($js*) or any of ($act*))
}

rule EICAR_Standard_Test_Signature {
    meta:
        description = "Standard EICAR Antivirus Test File (benign test string)"
        severity = "critical"
        target_data = "Antivirus EICAR Test Signature"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
