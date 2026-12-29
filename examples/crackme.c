#include <stdio.h>
#include <string.h>

unsigned char check_license(const char *input, unsigned long long len);

static const char expected_key[] = "K7-9F2-QX41-8Z3";

int main(int argc, char **argv)
{
	char input[64];
	unsigned long long len;

	if (argc == 1) {
		puts("Usage: ./crackme <license-key>");
		return 1;
	}

	strncpy(input, argv[1], 0x3F);
	input[63] = 0;
	len = strlen(input);

	if (check_license(input, len)) {
		puts("Access granted. Well played.");
		return 0;
	}

	puts("Access denied.");
	return 1;
}

unsigned char check_license(const char *input, unsigned long long len)
{
	char expected[16];
	unsigned int i;

	if (!input)
		return 0;
	if (len != 31)
		return 0;

	memcpy(expected, expected_key, 15);

	for (i = 0; i < 15; i++) {
		if (input[2 * i] != expected[i])
			return 0;
	}

	if ((unsigned char)input[30] != (expected[14] ^ 0xA5))
		return 0;

	return 1;
}

long long decode_payload(unsigned char *buf, unsigned long long len)
{
	unsigned char key = 0x5A;
	unsigned long long i;

	for (i = 0; i < len; i++) {
		buf[i] ^= key;
		key = (unsigned char)((key * 33) ^ (i + 0x5A));
	}

	return (long long)len;
}

void copy_user_input(const char *input)
{
	char buffer[32];

	strcpy(buffer, input);
	printf("Hello, %s!\n", buffer);
}
