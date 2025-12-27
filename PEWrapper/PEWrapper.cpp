#include "PEWrapper.h"

PEWrapper::PEWrapper(const std::vector<char>& unmapped_pe) { //implement exceptions

	auto dosheader = (IMAGE_DOS_HEADER*)unmapped_pe.data();

	auto ntheader = (IMAGE_NT_HEADERS*)(unmapped_pe.data() + dosheader->e_lfanew);

	m_pe.resize(ntheader->OptionalHeader.SizeOfImage, 0);

	std::memcpy(m_pe.data(), unmapped_pe.data(), 0x1000); //copy headers over

	for (int i{ 0 }; i < file_header()->NumberOfSections; ++i) {

		_IMAGE_SECTION_HEADER& sec_header = section()[i];

		std::memcpy(m_pe.data() + sec_header.VirtualAddress, unmapped_pe.data() + sec_header.PointerToRawData, min(sec_header.Misc.VirtualSize, sec_header.SizeOfRawData)); //hmmm
	}
}

std::uintptr_t PEWrapper::base() const {
	return (std::uintptr_t)m_pe.data();
}

_IMAGE_DOS_HEADER* PEWrapper::dos_header() const {
	return (_IMAGE_DOS_HEADER*)base();
}

_IMAGE_NT_HEADERS* PEWrapper::nt_header() const {
	return (_IMAGE_NT_HEADERS*)(base() + dos_header()->e_lfanew);
}

_IMAGE_OPTIONAL_HEADER64* PEWrapper::optional_header() const {
	return (_IMAGE_OPTIONAL_HEADER64*)&nt_header()->OptionalHeader;
}

_IMAGE_FILE_HEADER* PEWrapper::file_header() const {
	return (_IMAGE_FILE_HEADER*)&nt_header()->FileHeader;
}

_IMAGE_SECTION_HEADER* PEWrapper::section() const {
	return IMAGE_FIRST_SECTION(nt_header());
}

std::vector<Import> PEWrapper::imports() const {

	std::vector<Import> imports{};

	auto desc = (_IMAGE_IMPORT_DESCRIPTOR*)(base() + optional_header()->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);

	for (; desc->Name != NULL; ++desc) {

		auto oftthunk = (_IMAGE_THUNK_DATA64*)(base() + desc->OriginalFirstThunk);

		auto firstthunk = (_IMAGE_THUNK_DATA64*)(base() + desc->FirstThunk);

		for (; oftthunk->u1.AddressOfData != NULL; ++oftthunk, ++firstthunk) {

			imports.push_back({ (char*)(base() + desc->Name),  ((_IMAGE_IMPORT_BY_NAME*)(base() + oftthunk->u1.AddressOfData))->Name, &firstthunk->u1.Function });
		}
	}

	return imports;
}

std::vector<Section> PEWrapper::sections() const {

	std::vector<Section> sections{};

	for (int i{ 0 }; i < file_header()->NumberOfSections; ++i) {

		_IMAGE_SECTION_HEADER& sec_header = section()[i];

		sections.push_back({ (char*)sec_header.Name, sec_header.VirtualAddress, sec_header.SizeOfRawData, sec_header.PointerToRawData, sec_header.Characteristics });
	}

	return sections;
}

std::vector<Exception> PEWrapper::exceptions() const {

	std::vector<Exception> exceptions{};

	auto desc = (_IMAGE_RUNTIME_FUNCTION_ENTRY*)(base() + optional_header()->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress);

	for (; desc->BeginAddress != NULL; ++desc) {

		exceptions.push_back({ desc->BeginAddress, desc->EndAddress, desc->UnwindData });
	}

	return exceptions;
}

std::vector<Relocation> PEWrapper::relocations() const { //shitty but works

	std::vector<Relocation> relocations{};

	auto desc = (_IMAGE_BASE_RELOCATION*)(base() + optional_header()->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress);

	while (desc->SizeOfBlock) {

		DWORD count = (desc->SizeOfBlock - sizeof(_IMAGE_BASE_RELOCATION)) / sizeof(WORD);

		WORD* entries = (WORD*)(desc + 1);

		for (DWORD i = 0; i < count; i++) {
			WORD type = entries[i] >> 12; //high 4 bits
			WORD offset = entries[i] & 0xFFF; //low 12 bits

			relocations.push_back({ type, offset, desc->VirtualAddress });
		}

		desc = (_IMAGE_BASE_RELOCATION*)((BYTE*)desc + desc->SizeOfBlock);
	}

	return relocations;
}

std::vector<Debug> PEWrapper::debug() const { //vector cuz might add extended debug info

	std::vector<Debug> debug{};

	auto desc = (_IMAGE_DEBUG_DIRECTORY*)(base() + optional_header()->DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress);

	debug.push_back({ desc->Type, desc->SizeOfData, desc->AddressOfRawData, desc->PointerToRawData, desc->TimeDateStamp });

	return debug;
}

void PEWrapper::map() { //use exceptions

	LPVOID image_base = VirtualAlloc(nullptr, optional_header()->SizeOfImage, MEM_RESERVE , PAGE_NOACCESS);

	VirtualAlloc(image_base, optional_header()->SizeOfHeaders, MEM_COMMIT, PAGE_READWRITE);

	std::memcpy(image_base, m_pe.data(), optional_header()->SizeOfHeaders); //copy headers over
		
	for (int i{ 0 }; i < file_header()->NumberOfSections; ++i) {

		_IMAGE_SECTION_HEADER& sec_header = section()[i];

		VirtualAlloc((BYTE*)image_base + sec_header.VirtualAddress, ALIGN_UP(sec_header.Misc.VirtualSize, optional_header()->SectionAlignment), MEM_COMMIT, PAGE_EXECUTE_READWRITE); //add correct protections

		std::memcpy((BYTE*)image_base + sec_header.VirtualAddress, m_pe.data() + sec_header.VirtualAddress, min(sec_header.Misc.VirtualSize, sec_header.SizeOfRawData));
	}

	image_base_mapped = reinterpret_cast<std::uintptr_t>(image_base); //change this
}

std::uintptr_t PEWrapper::get_image_base() const {
	return image_base_mapped;
}

void PEWrapper::call_entry_point() const {

	void (*ep)() = reinterpret_cast<void(*)()>(get_image_base() + optional_header()->AddressOfEntryPoint); //change function signature if needed

	if (ep) {
		std::invoke(ep);
	}
}

bool PEWrapper::is_valid() const {
	return dos_header()->e_magic == MAGIC;
}