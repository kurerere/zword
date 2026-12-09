#include <stdint.h>
#include <string.h>

struct serial {
  uint32_t parts[3];
  int checksum;
};

static int parse_hex(const char *s, int digits, uint32_t *out) {
  uint32_t value = 0;
  for (int i = 0; i < digits; i++) {
    char c = s[i];
    uint32_t nibble;
    if (c >= '0' && c <= '9') nibble = (uint32_t)(c - '0');
    else if (c >= 'a' && c <= 'f') nibble = (uint32_t)(c - 'a' + 10);
    else return 0;
    value = value * 16 + nibble;
  }
  *out = value;
  return 1;
}

int check_serial(const char *key, struct serial *result) {
  uint32_t parts[3];
  int checksum = 0;
  size_t length = strlen(key);
  if (length != 20) return -1;
  if (!parse_hex(key, 8, &parts[0])) return 0;
  if (!parse_hex(key + 9, 4, &parts[1])) return 0;
  if (!parse_hex(key + 14, 6, &parts[2])) return 0;
  for (int k = 0; k < 3; k++) checksum += (int)(parts[k] & 0xff);
  memcpy(result->parts, parts, sizeof parts);
  result->checksum = checksum;
  return checksum % 7 == 3;
}

int main(int argc, char **argv) {
  struct serial out;
  if (argc < 2) return 2;
  return check_serial(argv[1], &out) ? 0 : 1;
}
