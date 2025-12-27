#include <Windows.h>
#include <iostream>
#include <cinttypes>
#include <memory>
#include "PEWrapper.h"

std::vector<char> parse_file(const char* file_name) {

	std::ifstream input{ file_name , std::ios::binary };

	if (!input.good()) {
		std::printf("failed to open file.");
		std::exit(0);
	}

	return { std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>() };
}

int WINAPI hooked_MessageBoxA(_In_opt_ HWND hWnd, _In_opt_ LPCSTR lpText, _In_opt_ LPCSTR lpCaption, _In_ UINT uType) {

	std::printf("MessageBox called with -> %s", lpText);

	return MessageBoxA(hWnd, lpText, lpCaption, uType);
}

static void show_info(std::shared_ptr<PEWrapper> image) {

	std::printf("\n    Iterating sections...\n\n");

	for (const auto& [name, vaddr, sizeraw, praw, charac] : image->sections()) {
		std::printf("Section -> %s\n", name);
	}

	std::printf("\n    Iterating imports...\n\n");

	for (const auto& [module, import, addr] : image->imports()) {
		std::printf("Import -> %s from %s\n", import, module);
	}

	std::printf("\n    Iterating exceptions...\n\n");

	for (const auto& [begin, end, unwind] : image->exceptions()) {
		std::printf("Begin -> %#x End -> %#x Unwind -> %#x\n", begin, end, unwind);
	}

	std::printf("\n    Iterating relocations...\n\n");

	for (const auto& [type, offset, rva] : image->relocations()) {
		std::printf("Type -> %#x Offset -> %#x Rva -> %#x\n", type, offset, rva);
	}

	std::printf("\n    Iterating debug information...\n\n");

	for (const auto& [type, size, addr, pointer, timestamp] : image->debug()) {
		std::printf("Type -> %#x Size -> %#x Rva -> %#x\n", type, size, addr);
	}
}

static void map_image(std::shared_ptr<PEWrapper> image) { //example pe mapping

	for (const auto& [module, import, addr] : image->imports()) {

		HMODULE dll = GetModuleHandleA(module);

		if (dll == NULL) {
			dll = LoadLibraryA(module);
		}

		if (dll != NULL)
			*addr = reinterpret_cast<std::uintptr_t>(GetProcAddress(dll, import));

		if (std::strcmp(import, "MessageBoxA") == 0) { //example IAT hook
			*addr = reinterpret_cast<std::uintptr_t>(hooked_MessageBoxA);
			std::printf("\nMessageBoxA hooked!\n");
		}
	}

	image->map(); //map cuz we need new base for reloc

	for (const auto& [type, offset, rva] : image->relocations()) {

		if (type == IMAGE_REL_BASED_DIR64) { //fix DIR64 entries

			std::uintptr_t delta = image->get_image_base() - image->optional_header()->ImageBase;

			*(std::uintptr_t*)((image->get_image_base() + rva) + offset) += delta;
		}

		//theres more to it
	}

	image->call_entry_point();
}

int main(int argc, char* argv[]) {

	if (argc != 2)
		return EXIT_FAILURE;

	std::printf("Small PEWrapper by @Cypher\n");

	auto image = std::make_shared<PEWrapper>(parse_file(argv[1]));

	if (!image->is_valid()) 
		return EXIT_FAILURE;

	show_info(image);

	//map_image(image);

	Sleep(INFINITE);

	return 0;
}
