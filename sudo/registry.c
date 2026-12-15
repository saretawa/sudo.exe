#include "registry.h"

#include "checks.h"

RegistryCheck regChecks[] = {
    {"AlwaysInstallElevated", "HKLM+HKCU both set to 1", "Install malicious MSI as SYSTEM"},
    {"Weak Service Key ACL", "User can modify service ImagePath", "Repoint service binary and gain SYSTEM"},
    {"Autorun Key Target", "Writable binary in Run/RunOnce", "Replace binary, runs at next admin logon"},
    {"Point and Print", "NoWarningNoElevation enabled", "PrintNightmare even when patched"},
    {"RpcEptMapper/Dnscache", "User can create Performance subkey", "Plant DLL loaded as SYSTEM, works pre patch on (Win7/2012)"},
    {"TaskCache ACL", "User can modify task action", "Redefine privileged task binary"},
    {"AppInit_DLLs", "LoadAppInit=1 and path writable", "DLL injected into every GUI process"},
    {"Winlogon Shell/Userinit", "Value writable by user", "Hijack admin logon execution"},
    {"IFEO Debugger", "Writable IFEO subkey", "Hijack any privileged binary launch"},
    {"KnownDLLs/SafeDllSearch", "Key writable or SafeMode=0", "DLL search order hijack on privileged processes"},
};

AutoRunKeys autorunKeys[] = {
                                 {HKEY_LOCAL_MACHINE, "SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"},
                                 {HKEY_LOCAL_MACHINE, "SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce"},
                                 {HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"},
                                 {HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce"},

                                 {HKEY_CURRENT_USER, "SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"},
                                 {HKEY_CURRENT_USER, "SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce"},
                                 {HKEY_CURRENT_USER, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"},
                                 {HKEY_CURRENT_USER, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce"}
                            };

void DisplayInfo(int id, char* addition) {
    if (addition == NULL) {
        printf("[*] [%s] can be abused, because %s, way to abuse it is [%s]\n", regChecks[id].name, regChecks[id].description, regChecks[id].exploit);
    }
    else {
        printf("[*] [%s] can be abused, specificly [%s], because %s, way to abuse it: [%s]\n", regChecks[id].name, addition, regChecks[id].description, regChecks[id].exploit);
    }
}

void IterrateSubKeyWrite(HKEY hKey, int infoId) {
    DWORD index = 0;
    char subkey[256] = { 0 };
    DWORD subkeysize = 256;

    while (RegEnumKeyExA(hKey, index, subkey, &subkeysize, NULL, NULL, NULL, NULL) == ERROR_SUCCESS) {
        index++;
        subkeysize = 256;
        HKEY hSubKey;

        if (RegOpenKeyExA(hKey, subkey, 0, KEY_SET_VALUE, &hSubKey) == ERROR_SUCCESS) {
            DisplayInfo(infoId, subkey);
            RegCloseKey(hSubKey);
        }
    }
    RegCloseKey(hKey);
}

int CheckInstallElevated() {
    HKEY hKey;
    BOOL hklmSet = FALSE;
    BOOL hkcuSet = FALSE;
    DWORD val, size = sizeof(DWORD);

    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Policies\\Microsoft\\Windows\\Installer", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        if (RegQueryValueExA(hKey, "AlwaysInstallElevated", NULL, NULL, (LPBYTE)&val, &size) == ERROR_SUCCESS) {
            if (val == 1) {
                hklmSet = TRUE;
            }
        }
        RegCloseKey(hKey);
    }

    size = sizeof(DWORD);

    if (RegOpenKeyExA(HKEY_CURRENT_USER, "SOFTWARE\\Policies\\Microsoft\\Windows\\Installer", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        if (RegQueryValueExA(hKey, "AlwaysInstallElevated", NULL, NULL, (LPBYTE)&val, &size) == ERROR_SUCCESS) {
            if (val == 1) {
                hkcuSet = TRUE;
            }
        }
        RegCloseKey(hKey);
    }
    if (hklmSet && hkcuSet) {
        DisplayInfo(0, NULL);
    }
    
    return 0;
}

int CheckServiceKeyACL() {
    HKEY hKey;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        IterrateSubKeyWrite(hKey, 1);
    }
    return 0;
}

int CheckAutoRunKeys() {
   
    for (int i = 0; i < sizeof(autorunKeys) / sizeof(autorunKeys[0]); i++) {
        HKEY hKey;
        DWORD idx = 0;
        char valueName[256] = { 0 };
        DWORD valueNameSize = 256;
        BYTE data[1024] = { 0 };
        DWORD dataSize = 1024;
        if (RegOpenKeyExA(autorunKeys[i].root, autorunKeys[i].path, 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            while (RegEnumValueA(hKey, idx, valueName, &valueNameSize, NULL, NULL, data, &dataSize) == ERROR_SUCCESS) {
                PathCheckResult result = checkPath((char*)data);
                if (result.binaryWritable) {
                    printf("[*] Autorun binary writable: %s\n", (char*)data);
                }

                if (result.dirWritable) {
                    printf("[*] Autorun directory writable: %s\n", (char*)data);
                }
                if (result.gapCount > 0) {
                    for (int g = 0; g < result.gapCount; g++) {
                        printf("[*] Autorun unquoted path gap: %s\n", result.gapPaths[g]);
                    }
                }
                idx++;
                valueNameSize = 256;
                dataSize = 1024;
            }
            RegCloseKey(hKey);
        }
        
    }

    return 0;
}

int CheckPointAndPrint() {
    HKEY hKey;
    DWORD val, size = sizeof(DWORD);

    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        if (RegQueryValueExA(hKey, "NoWarningNoElevationOnInstall", NULL, NULL, (LPBYTE)&val, &size) == ERROR_SUCCESS) {
            if (val == 1) {
                DisplayInfo(3, "NoWarningNoElevationOnInstall");
                RegCloseKey(hKey);
            }
        }
        size = sizeof(DWORD);
        if (RegQueryValueExA(hKey, "NoWarningNoElevationOnUpdate", NULL, NULL, (LPBYTE)&val, &size) == ERROR_SUCCESS) {
            if (val == 1) {
                DisplayInfo(3, "NoWarningNoElevationOnUpdate");
                RegCloseKey(hKey);
            }
        }
    }
    return 0;
}

int CheckPerfSubKeys() {
    HKEY hKey;

    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\RpcEptMapper", 0, KEY_CREATE_SUB_KEY, &hKey) == ERROR_SUCCESS) {
        DisplayInfo(4, "RpcEptMapper");
        RegCloseKey(hKey);
    }
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\Dnscache", 0, KEY_CREATE_SUB_KEY, &hKey) == ERROR_SUCCESS) {
        DisplayInfo(4, "Dnscache");
        RegCloseKey(hKey);
    }
    return 0;
}

int CheckTaskCache() {
    HKEY hKey;

    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tasks", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        IterrateSubKeyWrite(hKey, 5);
    }
    return 0;
}

int CheckAppInitDLL() {
    HKEY hKey;
    DWORD val, size = sizeof(DWORD);

    char dllPath[1024] = { 0 };
    DWORD dllPathSize = 1024;

    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        if (RegQueryValueExA(hKey, "LoadAppInit_DLLs", NULL, NULL, (LPBYTE)&val, &size) == ERROR_SUCCESS) {
            if (val == 1) {
                if (RegQueryValueExA(hKey, "AppInit_DLLs", NULL, NULL, &dllPath, &dllPathSize) == ERROR_SUCCESS) {
                    PathCheckResult result = checkPath((char*)dllPath);
                    if (result.binaryWritable) {
                        printf("[*] APPInit Dll writable: %s\n", (char*)dllPath);
                    }

                    if (result.dirWritable) {
                        printf("[*] APPInit Dll directory writable: %s\n", (char*)dllPath);
                    }
                    if (result.gapCount > 0) {
                        for (int g = 0; g < result.gapCount; g++) {
                            printf("[*] APPInit Dll unquoted path gap: %s\n", result.gapPaths[g]);
                        }
                    }
                }
            }
            RegCloseKey(hKey);
        }
    }

    return 0;
}