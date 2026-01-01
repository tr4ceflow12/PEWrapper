#pragma once
#include <Windows.h>
#include <winternl.h>
#include <iostream>
#include <algorithm>
#include <vector>
#include <fstream>

#define MAGIC 0x5A4D

#define ALIGN_UP(x, align) (((x) + ((align) - 1)) & ~((align) - 1))

struct Import {
	const char* m_module{};
	const char* m_import{};
	std::uintptr_t* m_import_address{}; //ignore
};

struct Section {
	const char* m_name{};
	DWORD m_virtual_address{};
	DWORD m_size_of_raw_data{};
	DWORD m_pointer_to_raw_data{};
	DWORD m_characteristics{};
};

struct Exception {
	DWORD m_begin{};
	DWORD m_end{};
	DWORD m_unwind_info{};
};

struct Relocation {
	WORD m_type{};
	WORD m_offset{};
	DWORD m_rva{};
};

struct Debug {
	DWORD m_type{};
	DWORD m_size{};
	DWORD m_addr_of_raw_data{};
	DWORD m_pointer_to_raw_data{};
	DWORD m_timestamp{};
};

class PEWrapper {
private:
	std::vector<char> m_pe{};
	std::uintptr_t image_base_mapped{};

public:

	explicit PEWrapper(const std::vector<char>&);

	std::uintptr_t base() const;

	_IMAGE_DOS_HEADER* dos_header() const;

	_IMAGE_NT_HEADERS* nt_header() const;

	_IMAGE_OPTIONAL_HEADER64* optional_header() const;

	_IMAGE_FILE_HEADER* file_header() const;

	_IMAGE_SECTION_HEADER* section() const; //first section after optional header

	void map();

	std::vector<Import> imports() const;

	std::vector<Section> sections() const;

	std::vector<Exception> exceptions() const;

	std::vector<Relocation> relocations() const;

	std::vector<Debug> debug() const;

	std::uintptr_t get_image_base() const; //only valid if in mapped state

	void call_entry_point() const;

	bool is_valid() const;

};