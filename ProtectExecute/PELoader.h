#pragma once
#include <fstream>
#include <iostream>
#include <string>
#include <vector>
#include <Windows.h>
#include "Log.h"

class PELoader
{
public:
	PELoader(std::string program_path);
	~PELoader();

	int ExecutePE();
	bool AnalyzeHeader();
	bool ApplyRelocation(char *image_base);
	bool AnalyzeImportTable();

	bool Initialized;

private:
	HANDLE exeHandle;
	std::vector<char> exeBuffer;

	PIMAGE_DOS_HEADER GetDosHeader() {
		return reinterpret_cast<PIMAGE_DOS_HEADER>(exeBuffer.data());
	}

	PIMAGE_NT_HEADERS GetNtHeaders() {
		return reinterpret_cast<PIMAGE_NT_HEADERS>(exeBuffer.data() + GetDosHeader()->e_lfanew);
	}

	PIMAGE_FILE_HEADER GetFileHeader() {
		return &GetNtHeaders()->FileHeader;
	}

	PIMAGE_SECTION_HEADER GetSectionHeader() {
		return IMAGE_FIRST_SECTION(GetNtHeaders());
	}

	DWORD RvaToOffset(DWORD rva);
};

