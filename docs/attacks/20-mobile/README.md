# Mobile applications

[← All categories](../README.md) · Part III — Specialized domains · 10 attacks

Mobile application attacks target the app binary, the data it keeps on the device, the way it talks to back ends and other apps, and the device fleet it runs on. They matter because phones hold session tokens, payment credentials, MFA factors and corporate data, run in environments the organization does not fully control, and ship app code that anyone can download, decompile and instrument. The common root cause is trusting the client: assuming local storage is private, that the network path is safe, that inter-app entry points are only called by friendly code, and that the app runs unmodified on an uncompromised, managed device.

```mermaid
flowchart TD
    ROOT["Mobile applications"]
    ROOT --> DATA["Data at rest and in transit"]
    ROOT --> IPC["Inter-app and embedded content"]
    ROOT --> INTEG["App and runtime integrity"]
    ROOT --> DEVICE["Device and user layer"]
    DATA --> D1["Insecure local data storage"]
    DATA --> D2["Insecure network communication and missing pinning"]
    IPC --> I1["Insecure deep links and intents"]
    IPC --> I2["Exported Android components"]
    IPC --> I3["WebView vulnerabilities"]
    INTEG --> T1["App reverse engineering and repackaging"]
    INTEG --> T2["Runtime tampering and hooking"]
    DEVICE --> V1["Overlay and accessibility-service malware"]
    DEVICE --> V2["Insecure biometric and local authentication"]
    DEVICE --> V3["Mobile device management gaps"]
```

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Insecure local data storage](01-insecure-local-data-storage.md) | High | Insecure local data storage happens when a mobile app writes tokens, credentials, personal data or keys to places on the device that other apps, backups, logs or anyone holding the device can read. |
| [Insecure network communication and missing pinning](02-insecure-network-communication-and-missing-pinning.md) | High | Mobile apps routinely talk to back ends over hostile networks such as public Wi-Fi, so any cleartext traffic or broken certificate validation lets an on-path adversary read or alter API calls, steal tokens and inject content. |
| [App reverse engineering and repackaging](03-app-reverse-engineering-and-repackaging.md) | Medium | Mobile app packages are distributed to every user, so anyone can decompile them, study the logic, extract embedded secrets, and repackage a modified copy (with ads, malware, removed licence checks or altered API calls) signed with a different key. |
| [Insecure deep links and intents](04-insecure-deep-links-and-intents.md) | High | Deep links (custom URL schemes, Android App Links, iOS Universal Links) and Android intents are entry points that let other apps and web pages open screens and pass data into an app. |
| [Exported Android components](05-exported-android-components.md) | High | Android apps are built from activities, services, broadcast receivers and content providers; any of these marked as exported can be invoked by every other app on the device. |
| [WebView vulnerabilities](06-webview-vulnerabilities.md) | High | A WebView embeds a browser engine inside a native app, and many apps then bridge that web content to native code, local files and session tokens. |
| [Overlay and accessibility-service malware](07-overlay-and-accessibility-service-malware.md) | High | Android banking trojans and spyware abuse two legitimate platform features: drawing windows over other apps (overlays) and the Accessibility API, which can read screen content and perform taps on the user's behalf. |
| [Insecure biometric and local authentication](08-insecure-biometric-and-local-authentication.md) | High | Many apps gate access with Face ID, Touch ID or Android biometrics, but implement it as a simple yes/no callback: if the OS says "success", the app unlocks. |
| [Runtime tampering and hooking](09-runtime-tampering-and-hooking.md) | Medium | On a rooted, jailbroken or emulated device, anyone can attach instrumentation to a running app, hook its functions and change return values or memory: disabling certificate pinning, skipping license or jailbreak checks, unlocking premium features, forging game state, or automating fraud. |
| [Mobile device management gaps](10-mobile-device-management-gaps.md) | High | Phones and tablets now hold corporate email, chat, files and MFA, yet many organizations let unmanaged or loosely managed devices reach that data. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
