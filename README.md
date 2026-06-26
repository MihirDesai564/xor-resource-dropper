# xor-resource-dropper
Educational Windows malware development project showcasing process injection, anti-static analysis via XOR + API hiding, and resource section usage. Built for cybersecurity research and red teaming.

# Advanced Process Injection Dropper (Educational / Red Team Tool)

A custom Windows dropper implementing classic process injection techniques with multiple evasion features. Built to demonstrate skills in malware development, Windows internals, anti-analysis, and red team operations.

**⚠️ DISCLAIMER**  
This project is for **educational and authorized red teaming / penetration testing purposes only**. Misuse of this code against systems you do not own or have explicit permission to test is illegal. The author is not responsible for any damage or legal consequences resulting from the use of this software.

---

## Features

- **Resource-based Payload Storage**  
  The malicious payload is embedded in the PE's resource section (`RT_RCDATA`) and encrypted with XOR at compile time.

- **Runtime XOR Decryption**  
  Simple but effective XOR decryption using a rolling key.

- **API Hiding (No Suspicious IAT Entries)**  
  Critical injection APIs (`VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`) are:
  - Stored encrypted in the binary
  - Decrypted at runtime
  - Dynamically resolved using `GetModuleHandle` + `GetProcAddress`

- **Process Injection**  
  - Locates a running `notepad.exe` process
  - Allocates executable memory in the remote process
  - Writes decrypted payload into the remote process
  - Executes payload via `CreateRemoteThread`

- **Evasion**  
  Currently bypasses Windows Defender (as of the time of testing). Uses common injection techniques while minimizing static indicators.

---
