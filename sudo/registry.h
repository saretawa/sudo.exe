#pragma once
#ifdef __cplusplus
extern "C" {
#endif
#include <windows.h>

typedef struct {
	const char* name;
	const char* description;
	const char* exploit;
} RegistryCheck;

typedef struct { 
	HKEY root; 
	const char* path; 
} AutoRunKeys;

int CheckInstallElevated();
int CheckServiceKeyACL();
int CheckAutoRunKeys();
int CheckPointAndPrint();
int CheckPerfSubKeys();
int CheckTaskCache();
int CheckAppInitDLL();


#ifdef __cplusplus
}
#endif