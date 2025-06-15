#include "PELoader.h"

PELoader::PELoader(std::string program_path)
{
    Log::LDebug("[PELoader] Initializing...");

    exeHandle = CreateFileA(program_path.c_str(), GENERIC_READ, NULL, NULL, OPEN_EXISTING, NULL, NULL);
    Initialized = exeHandle != INVALID_HANDLE_VALUE;

    if (!Initialized) {
        Log::LDebug("[PELoader] Failed to open file: " + program_path);
        return;
    }

    DWORD fileSize = GetFileSize(exeHandle, NULL);
    if (fileSize == INVALID_FILE_SIZE) {
        Log::LDebug("[PELoader] Failed to get file size.");
        CloseHandle(exeHandle);
        return;
    }
    exeBuffer.resize(fileSize);
    DWORD bytesRead;
    if (!ReadFile(exeHandle, exeBuffer.data(), fileSize, &bytesRead, NULL) || bytesRead != fileSize) {
        Log::LDebug("[PELoader] Failed to read file.");
        CloseHandle(exeHandle);
        return;
    }

    Log::LDebug("[PELoader] Initialize done.");
}

PELoader::~PELoader()
{
    Log::LDebug("[PELoader] Processing destruct...");
    CloseHandle(exeHandle);
    Log::LDebug("[PELoader] Destruct done.");
}

bool PELoader::AnalyzeHeader()
{
    PIMAGE_DOS_HEADER dosHeader = reinterpret_cast<PIMAGE_DOS_HEADER>(exeBuffer.data());
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
        std::cerr << "Error: Not a valid PE file (Invalid DOS signature)." << std::endl;
        return false;
    }

    PIMAGE_NT_HEADERS ntHeaders = reinterpret_cast<PIMAGE_NT_HEADERS>(exeBuffer.data() + dosHeader->e_lfanew);
    if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) {
        std::cerr << "Error: Not a valid PE file (Invalid NT signature)." << std::endl;
        return false;
    }

    PIMAGE_FILE_HEADER fileHeader = &ntHeaders->FileHeader;
    PIMAGE_SECTION_HEADER sectionHeader = IMAGE_FIRST_SECTION(ntHeaders);
    for (int i = 0; i < fileHeader->NumberOfSections; ++i) {
        std::cout << "Section " << i + 1 << ": " << sectionHeader[i].Name << std::endl;
        std::cout << "Virtual Size: " << sectionHeader[i].Misc.VirtualSize << std::endl;
        std::cout << "Virtual Address: " << sectionHeader[i].VirtualAddress << std::endl;
        std::cout << "Size of Raw Data: " << sectionHeader[i].SizeOfRawData << std::endl;
        std::cout << "Pointer to Raw Data: " << sectionHeader[i].PointerToRawData << std::endl;
    }
    return true;
}

bool PELoader::ApplyRelocation(char *image_base)
{
    ULONGLONG delta = reinterpret_cast<ULONGLONG>(image_base) - GetNtHeaders()->OptionalHeader.ImageBase;
    if (delta == 0) {
        Log::LDebug("[PELoader] 再配置は不要です．");
        return true;
    }

    std::cout << "Image rebased. Applying relocations..." << std::endl;
        
    IMAGE_DATA_DIRECTORY relocDir = GetNtHeaders()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (relocDir.VirtualAddress == 0) {
        // 再配置情報がないDLL/EXEは、移動できない
        std::cerr << "Error: Image needs relocation, but no relocation data found." << std::endl;
        VirtualFree(image_base, 0, MEM_RELEASE);
        return false;
    }

    PIMAGE_BASE_RELOCATION relocBlock = (PIMAGE_BASE_RELOCATION)(image_base + relocDir.VirtualAddress);
    while (relocBlock->VirtualAddress > 0) {
        DWORD count = (relocBlock->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        WORD* typeOffset = (WORD*)((char*)relocBlock + sizeof(IMAGE_BASE_RELOCATION));

        for (DWORD i = 0; i < count; ++i) {
            // 上位4ビットがタイプ、下位12ビットがオフセット
            int type = typeOffset[i] >> 12;
            int offset = typeOffset[i] & 0xFFF;

            if (type == IMAGE_REL_BASED_DIR64) {
                ULONGLONG* patchAddress = (ULONGLONG*)(image_base + relocBlock->VirtualAddress + offset);
                *patchAddress += delta;
            }
        }
        // 次の再配置ブロックへ
        relocBlock = (PIMAGE_BASE_RELOCATION)((char*)relocBlock + relocBlock->SizeOfBlock);
    }
    std::cout << "Relocations applied." << std::endl;
    return true;
}


bool PELoader::AnalyzeImportTable()
{
    auto ntHeaders = GetNtHeaders();
    if (ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress == 0) {
        Log::LDebug("[PELoader] No import table found.");
        return false;
    }

    auto offset = RvaToOffset(ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
    PIMAGE_IMPORT_DESCRIPTOR importDescriptor = reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(exeBuffer.data() + offset);

    for (; importDescriptor->Name != 0; ++importDescriptor) {
        char* dllName = exeBuffer.data() + RvaToOffset(importDescriptor->Name);
        std::cout << "Importing DLL: " << dllName << std::endl;
        HMODULE hModule = LoadLibraryA(dllName);
        if (hModule == nullptr) {
            std::cerr << "Error: Failed to load DLL: " << dllName << std::endl;
            return false;
        }

        PIMAGE_THUNK_DATA64 thunk;
        if (importDescriptor->OriginalFirstThunk) {
            thunk = reinterpret_cast<PIMAGE_THUNK_DATA64>(exeBuffer.data() + RvaToOffset(importDescriptor->OriginalFirstThunk));
        }
        else {
            thunk = reinterpret_cast<PIMAGE_THUNK_DATA64>(exeBuffer.data() + RvaToOffset(importDescriptor->FirstThunk));
        }

        PIMAGE_THUNK_DATA64 iat = (PIMAGE_THUNK_DATA64)(exeBuffer.data() + RvaToOffset(importDescriptor->FirstThunk));
        for (; thunk->u1.AddressOfData != 0; ++thunk, ++iat) {
            FARPROC funcAddress = nullptr;
            if (IMAGE_SNAP_BY_ORDINAL64(thunk->u1.Ordinal)) {
                // Import by ordinal
                LPCSTR ordinal = MAKEINTRESOURCEA(IMAGE_ORDINAL64(thunk->u1.Ordinal));
                funcAddress = GetProcAddress(hModule, ordinal);
            } else {
                // Import by name
                PIMAGE_IMPORT_BY_NAME importByName = reinterpret_cast<PIMAGE_IMPORT_BY_NAME>(exeBuffer.data() + RvaToOffset(thunk->u1.AddressOfData));
                funcAddress = GetProcAddress(hModule, importByName->Name);
            }

            if (funcAddress == nullptr) {
                std::cerr << "Error: Failed to get address for function: " << (thunk->u1.Ordinal & 0xFFFF) << std::endl;
                return false;
            }

            iat->u1.Function = reinterpret_cast<ULONGLONG>(funcAddress);
        }
    }
}


int PELoader::ExecutePE()
{
    Log::LDebug("[PELoader] 実行開始します...");

    char* imageBase = static_cast<char*>(VirtualAlloc(
        reinterpret_cast<void*>(GetNtHeaders()->OptionalHeader.ImageBase),
        GetNtHeaders()->OptionalHeader.SizeOfImage,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_EXECUTE_READWRITE
    ));

    if (imageBase == nullptr)
    {
        Log::LDebug("[PELoader] ImageBase へのメモリ割り当てに失敗しました．他のアドレスを確保します...");
        imageBase = static_cast<char*>(VirtualAlloc(
            nullptr,
            GetNtHeaders()->OptionalHeader.SizeOfImage,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE
        ));
        if (imageBase == nullptr) {
            Log::LDebug("[PELoader] メモリ割り当てに失敗しました．");
            return 1;
        }
    }

    Log::LDebug("[PELoader] アドレス " + std::to_string((ULONGLONG)imageBase) + " に確保しました．");

    // Copy headers
    memcpy(imageBase, exeBuffer.data(), GetNtHeaders()->OptionalHeader.SizeOfHeaders);

    // Copy sections
    PIMAGE_SECTION_HEADER sectionHeader = GetSectionHeader();
    for (int i = 0; i < GetFileHeader()->NumberOfSections; ++i) {
        DWORD sectionSize = sectionHeader[i].SizeOfRawData;
        memcpy(imageBase + sectionHeader[i].VirtualAddress,
            exeBuffer.data() + sectionHeader[i].PointerToRawData,
            sectionSize);
    }

	// Apply relocations
	if (!ApplyRelocation(imageBase)) {
		Log::LDebug("[PELoader] 再配置の適用に失敗しました．");
		VirtualFree(imageBase, 0, MEM_RELEASE);
		return 1;
	}

    // Resolve imports
    if (!AnalyzeImportTable()) {
        Log::LDebug("[PELoader] インポートテーブルの解析に失敗しました．");
        VirtualFree(imageBase, 0, MEM_RELEASE);
        return 1;
    }

    void* entryPointAddress = imageBase + GetNtHeaders()->OptionalHeader.AddressOfEntryPoint;
    static_cast<void(*)()>(entryPointAddress)();
    VirtualFree(imageBase, 0, MEM_RELEASE);
    return 0;
}

DWORD PELoader::RvaToOffset(DWORD rva)
{
    PIMAGE_SECTION_HEADER sectionHeader = GetSectionHeader();
    for (int i = 0; i < GetFileHeader()->NumberOfSections; ++i) {
        if (rva >= sectionHeader[i].VirtualAddress &&
            rva < sectionHeader[i].VirtualAddress + sectionHeader[i].Misc.VirtualSize) {
            return sectionHeader[i].PointerToRawData + (rva - sectionHeader[i].VirtualAddress);
        }
    }
    return 0; // Invalid RVA
}

