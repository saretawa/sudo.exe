#include <iostream>
#include <windows.h>

#include "tokens.h"
#include "services.h"
#include "tasks.h"
#include "registry.h"

using namespace std;


int main() {
	HANDLE th;
	OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &th);

	cout << "---------------------------|Checking Current Privileges|---------------------------\n";
	if (checkTokens()) {
		cout << "You Are Already Administrator Dummy -_-\n";
		return 0;
	}
	cout << "\n\n";
	cout << "---------------------|Checking Writable/Unquoted Service Paths|---------------------\n";
	if (checkServices()) {
		cout << "Failed To Check Services\n";
		return 0;
	}
	cout << "\n\n";
	cout << "-----------------------|Checking Overwritable Scheduled Tasks|-----------------------\n";
	if (checkTasks()) {
		cout << "Failed To Check Tasks\n";
		return 0;
	}
	cout << "\n\n";
	cout << "-----------------------|Checking Registry For Possible Missconfiguration|-----------------------\n";
	if (CheckInstallElevated()) {
		cout << "Failed To Check AlwaysInstallElevated\n";
		return 0;
	}
	if (CheckServiceKeyACL()) {
		cout << "Failed To Check Weak Service Key ACL\n";
		return 0;
	}
	if (CheckAutoRunKeys()) {
		cout << "Failed To Check AutoRunKeys\n";
		return 0;
	}
	if (CheckPointAndPrint()) {
		cout << "Failed To Check PointAndPrint\n";
		return 0;
	}
	if (CheckPerfSubKeys()) {
		cout << "Failed To Check RpcEptMapper/Dnscache\n";
		return 0;
	}
	if (CheckTaskCache()) {
		cout << "Failed To Check Task Cache\n";
		return 0;
	}
	if (CheckAppInitDLL()) {
		cout << "Failed To Check AppInitDLL\n";
		return 0;
	}
}