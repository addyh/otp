/*
 * Version: 2024-04-05
 */

#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <stdlib.h>
#include <getopt.h>
#include "urldecode.h"

#define MAX_NAME_COL_SIZE 30
#define DEFAULT_FILE_LOCATION "/mnt/data/auth/pwds/otps/otps.txt"
#define DEBUG 0

char *issuers_file_location = 0;
int num_otps = 0;

struct OtpAuth *getOTPs();
void printHelp();
void printIssuersList();
int askForIssuer();
void printCodeFromID(int id);
int lookupIssuer(char* issuer_input);

struct OtpAuth {
	char* line;
	char *name;
	char *username;
	char *secret;
	char *algorithm;
	char *digits;
	char *period;
};

struct OtpAuth *getOTPs() {
	FILE *issuers_file_ptr;

	if ( ! issuers_file_location) {
		issuers_file_location = DEFAULT_FILE_LOCATION;
	}

	issuers_file_ptr = fopen(issuers_file_location, "r");

	char otp_str[4096];
	struct OtpAuth *otps = malloc(sizeof(struct OtpAuth) * 4096);

	if (issuers_file_ptr != NULL) {

		int i = 0;
		while (fgets(otp_str, 4096, issuers_file_ptr)) {

			char *line = urlDecode(otp_str);
			char name[1024];
			char username[1024];
			char secret[1024];
			char algorithm[1024];
			char digits[1024];
			char period[1024];

			sscanf(line, "otpauth://totp/%1023[^:]:%1023[^?]?secret=%1023[^&]&algorithm=%1023[^&]&digits=%1023[^&]&period=%1023s", name, username, secret, algorithm, digits, period);

			otps[i].line = line;
			otps[i].name = strndup(name, 1024);
			otps[i].username = strndup(username, 1024);
			otps[i].secret = strndup(secret, 1024);
			otps[i].algorithm = strndup(algorithm, 1024);
			otps[i].digits = strndup(digits, 1024);
			otps[i].period = strndup(period, 1024);
			num_otps++;

			i++;
		}

	} else {
		printf("Not able to open the file '%s'\n", issuers_file_location);
		exit(EXIT_FAILURE);
	}

	fclose(issuers_file_ptr);

	return otps;
}

void printHelp() {
		printf("Usage: otp (OPTIONS) (ISSUER_ENTRY_NAME_OR_ID)\n");
		printf("\n");
		printf("Options:\n");
		printf(" -h, --help          Show help menu.\n");
		printf(" -d, --debug         Enable debug printing.\n");
		printf(" -l, --list          List all issuer entries.\n");
		printf(" -f, --file (FILE)   Specify the otp text file.\n");
		printf("\n");
		printf("Default file location: %s\n", DEFAULT_FILE_LOCATION);
		return;
}

void printIssuersList() {
	struct OtpAuth *otps = getOTPs();
	printf("Issuers:\n");

	// Set name column size
	int name_col_size = 0;
	for (int i = 0; otps[i].name != NULL; i++) {
		int s = strlen(otps[i].name);
		if ( s > name_col_size ) {
			name_col_size = s;
		}
		if ( name_col_size > MAX_NAME_COL_SIZE ) {
			name_col_size = MAX_NAME_COL_SIZE;
		}
	}
	// Print issuers table
	for (int i = 0; otps[i].name != NULL; i++) {
		// Show list ids as +1, but keep it 0-indexed
		printf(" - %2d | %-*s | %s\n", i+1, name_col_size, otps[i].name, otps[i].username);
	}

	return;
}

int askForIssuer() {
	char line[256];
	int input;
	int id;
	printf("Enter ID: ");
	if (fgets(line, sizeof(line), stdin)) {
		if (1 == sscanf(line, "%d", &input)) {
			// Account for showing list ids as +1
			id = input - 1;
			if ( id >= 0 && id < num_otps ) {
				return id;
			}
			else {
				return -1;
			}
		}
	}
	return -1;
}

void printCodeFromID(int id) {
	struct OtpAuth *otps = getOTPs();
	char buf[1024];
	if ( id >= 0 && id < num_otps ) {
		snprintf(buf, 1024, "oathtool --totp -b %s", otps[id].secret);
		system(buf);
	} else {
		printf("Invalid Issuer ID.\n");
		exit(EXIT_FAILURE);
	}
}

int lookupIssuer(char* issuer_input) {
	struct OtpAuth *otps = getOTPs();
	int issuer_id;
	if (1 == sscanf(issuer_input, "%d", &issuer_id)) {
		// Account for showing list ids as +1
		printCodeFromID(issuer_id - 1);
		return 0;
	} else {
		return -1;
	}
}

int main(int argc, char* argv[]) {

	static int print_help;
	static int print_issuers_list;
	static int print_debug;
	// static char *issuer_cmdline_input;
	char *issuer_input = 0;
	bool valid_option_set = 1;
	bool default_functionality = 0;

	// @TODO: work on issuer_cmdline_input -i option
	static struct option long_options[] = {
		// {"issuer",  no_argument,       &issuer_cmdline_input, 'i'},
		{"list",    no_argument,       &print_issuers_list,   'l'},
		{"help",    no_argument,       &print_help,           'h'},
		{"debug",   no_argument,       &print_debug,          'd'},
		{"file",    required_argument, 0,                     'f'},
		{0,         0,                 0,                      0 }
	};

	int opt;
	int option_index = 0;
	while ( ( opt = getopt_long(argc, argv, "lhdf:", long_options, &option_index) ) != -1 ) {
		switch (opt) {
			case 0:
				break;

			case 'h':
				print_help = 1;
				break;

			case 'l':
				print_issuers_list = 1;
				break;

			case 'd':
				print_debug = 1;
				break;

			case 'f':
				issuers_file_location = optarg;
				break;

			default:
				valid_option_set = 0;
				break;
		}
	}

	// Remaining command line arguments (non options)
	if (optind < argc) {
		if (argc >= 2) {
			issuer_input = argv[optind];
		}
		// while (optind < argc)
		// 	printf("%s ", argv[optind++]);
		// putchar('\n');
	}

	 if ( argc <= 1 ) {
		// No args set
		default_functionality = 1;
	}

	if ( DEBUG || print_debug ) {
		printf(" ------------- DEBUG -------------\n");
		printf("print_debug               %d\n", print_debug);
		printf("print_help                %d\n", print_help);
		printf("print_issuers_list        %d\n", print_issuers_list);
		printf("default_functionality     %d\n", default_functionality);
		printf("valid_option_set          %d\n", valid_option_set);
		printf("issuer_input              %s\n", issuer_input);
		printf(" ------------- DEBUG -------------\n");
	}

	if (print_help) {
		// -h
		printHelp();
		return EXIT_SUCCESS;
	} else if (print_issuers_list) {
		// -l
		printIssuersList();
		// return EXIT_SUCCESS;
	} else if ( default_functionality || (!issuer_input && valid_option_set) ) {
		printIssuersList();
		int issuer_id = askForIssuer();
		if (issuer_id != -1) {
			printCodeFromID(issuer_id);
			return EXIT_SUCCESS;
		} else {
			printf("Invalid Input.\n");
			return EXIT_FAILURE;
		}
	}
	
	if (issuer_input) {
		// Issuer arg given
		if ( -1 != lookupIssuer(issuer_input) ) {
			return EXIT_SUCCESS;
		} else {
			printf("Invalid Issuer ID or Name given.\n");
			return EXIT_FAILURE;
		}
	} else if ( !valid_option_set ) {
		// No valid options given
		fprintf(stderr, "%s", "No valid options given.\n");
		return EXIT_FAILURE;
	}

	return EXIT_SUCCESS;
}
