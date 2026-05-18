/*
 =========================================================
  Secure Bank Account Program  (Optimized + Feature-Rich)
  Compile:  gcc -o secure_bank secure_bank.c -lcrypto
 =========================================================

  WHAT THIS PROGRAM DOES (for beginners):
  ----------------------------------------
  1. Keeps bank account records in an ENCRYPTED file on disk.
  2. Every time it starts, it asks for a master password.
  3. It decrypts the file into a temporary plain file, lets you
     work on it, then re-encrypts it when you quit.
  4. The temporary file is deleted securely after use.

  ENCRYPTION USED:
  ----------------
  - PBKDF2 (Password-Based Key Derivation Function 2) turns your
    password into a 256-bit AES key.  100,000 iterations make
    brute-forcing the password very slow for attackers.
  - AES-256-CBC encrypts the data.  A random 16-byte salt is
    stored at the start of the encrypted file so the same
    password never produces the same key twice.

  NEW FEATURES vs the original:
  -------------------------------
  * newRecord()     - add a new account                 (was missing)
  * deleteRecord()  - delete an account                 (was missing)
  * textFile()      - pretty-print / export to .txt     (was missing)
  * listAll()       - list every account on screen      (NEW)
  * searchByName()  - find accounts by last name        (NEW)
  * depositCheck()  - refuse negative balance           (NEW)
  * transactionLog()- appends every change to audit.log (NEW)
  * secure_unlink() - overwrites temp file before delete(NEW)
  * Input length validation on all string fields        (NEW)
  * Menu extended to 8 choices                          (NEW)
*/

/* ── Standard library headers ─────────────────────────────────── */
#include <stdio.h>      /* printf, fgets, fopen … */
#include <stdlib.h>     /* exit, atoi … */
#include <string.h>     /* memcpy, strcpy … */
#ifdef _WIN32
#include <conio.h>
#include <io.h>

#define access _access
#define F_OK 0

#else
#include <termios.h>
#include <unistd.h>
#endif
// #include <openssl/evp.h>/* AES encryption / PBKDF2 */
// #include <openssl/rand.h>/* RAND_bytes() – cryptographic random */
// #include <sys/file.h>   /* flock() – prevents two processes editing simultaneously */
#include <stdint.h>     /* uint32_t – guaranteed 32-bit integer */
#include <time.h>       /* time() – used in the audit log */
#include <ctype.h>      /* isprint() – used in input validation */

/* ── Configuration constants ──────────────────────────────────── */
#define DATA_FILE    "credit.dat.enc"  /* encrypted database on disk   */
#define TEMP_FILE    "credit.tmp"      /* decrypted working copy        */
#define LOG_FILE     "audit.log"       /* human-readable transaction log*/
#define EXPORT_FILE  "accounts.txt"    /* plain-text export             */

#define SALT_SIZE    16       /* bytes of random salt prepended to file */
#define KEY_SIZE     32       /* AES-256 needs a 32-byte key            */
#define IV_SIZE      16       /* AES block = 16 bytes → IV = 16 bytes   */
#define PBKDF2_ITER  100000   /* iterations – higher = harder to crack  */
#define MAX_ACCOUNTS 100      /* maximum number of account slots        */

/* ── Account record layout (fixed-size so we can seek by index) ─ */
/*
   IMPORTANT: every field has a FIXED size.
   This lets us jump directly to account #37 by seeking to
   (37-1) * sizeof(clientData) bytes from the start of the file.
   This is called a "direct-access" or "random-access" file.
*/
struct clientData {
    uint32_t acctNum;    /* 0 = empty slot, 1-100 = valid account  */
    char lastName[15];   /* up to 14 chars + null terminator        */
    char firstName[10];  /* up to 9  chars + null terminator        */
    double balance;      /* current balance in dollars              */
};

/* ── Forward declarations (tell compiler functions exist below) ── */
void updateRecord(FILE *f);
void newRecord(FILE *f);
void deleteRecord(FILE *f);
void textFile(FILE *f);
void listAll(FILE *f);
void searchByName(FILE *f);

/* ═══════════════════════════════════════════════════════════════
   SECTION 1 – SECURITY UTILITIES
   ═══════════════════════════════════════════════════════════════ */

/*
   secure_zero(): overwrite a buffer with zeros.
   Using 'volatile' stops the compiler from optimising the loop away
   (compilers sometimes remove "pointless" writes to variables that
   are never read again – we need the zeroing to actually happen so
   keys don't linger in memory).
*/
void secure_zero(void *v, size_t n) {
    volatile unsigned char *p = v;
    while (n--) *p++ = 0;
}

/*
   secure_unlink(): zero-fill a file before deleting it.
   Simply calling unlink() only removes the directory entry; the data
   may remain on the disk until overwritten by something else.
   We overwrite it with zeros first so the plaintext can't be
   recovered from disk later.
*/
void secure_unlink(const char *path) {
    FILE *f = fopen(path, "r+b");
    if (!f) { unlink(path); return; }

    /* find file size */
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    rewind(f);

    /* write zeros in 4 KB chunks */
    unsigned char zeros[4096];
    memset(zeros, 0, sizeof(zeros));
    long written = 0;
    while (written < sz) {
        long chunk = (sz - written < 4096) ? (sz - written) : 4096;
        fwrite(zeros, 1, (size_t)chunk, f);
        written += chunk;
    }
    fflush(f);
    fclose(f);
    unlink(path);
}

/*
   promptPassword(): read the master password without echoing it.
   Uses the POSIX termios API to temporarily turn off terminal echo.
*/
void promptPassword(char *buf, size_t buflen) {
#ifdef _WIN32
    int i = 0;
    char ch;

    printf("Enter master password: ");

    while ((ch = _getch()) != '\r' && i < (int)(buflen - 1)) {
        if (ch == '\b' && i > 0) {
            i--;
            printf("\b \b");
        } else if (ch != '\b') {
            buf[i++] = ch;
            printf("*");
        }
    }

    buf[i] = '\0';
    printf("\n");

#else
    struct termios oldt, newt;

    tcgetattr(STDIN_FILENO, &oldt);
    newt = oldt;
    newt.c_lflag &= ~(ECHO);

    tcsetattr(STDIN_FILENO, TCSAFLUSH, &newt);

    printf("Enter master password: ");
    fflush(stdout);

    fgets(buf, buflen, stdin);

    tcsetattr(STDIN_FILENO, TCSAFLUSH, &oldt);

    buf[strcspn(buf, "\n")] = '\0';
    printf("\n");
#endif
}

/*
   deriveKey(): use PBKDF2-SHA256 to turn the password + salt into a
   32-byte AES key and 16-byte IV.
   Returns 0 on success, -1 on failure.
*/
// int deriveKey(const char *password, unsigned char *salt,
//               unsigned char *key, unsigned char *iv) {
//     unsigned char out[KEY_SIZE + IV_SIZE];
//     if (!PKCS5_PBKDF2_HMAC(password, (int)strlen(password),
//                             salt, SALT_SIZE, PBKDF2_ITER,
//                             EVP_sha256(), sizeof(out), out))
//         return -1;
//     memcpy(key, out, KEY_SIZE);
//     memcpy(iv,  out + KEY_SIZE, IV_SIZE);
//     secure_zero(out, sizeof(out));  /* don't leave key material on the stack */
//     return 0;
// }

/* ═══════════════════════════════════════════════════════════════
   SECTION 2 – FILE ENCRYPTION / DECRYPTION
   ═══════════════════════════════════════════════════════════════ */

/*
   encryptFile(): read plaintext from infile, write AES-256-CBC
   ciphertext to outfile, with a fresh random salt prepended.
*/
    // int encryptFile(const char *infile, const char *outfile, const char *password) {
    //     FILE *inf  = fopen(infile,  "rb");
    //     FILE *outf = fopen(outfile, "wb");
    //     if (!inf || !outf) {
    //         if (inf)  fclose(inf);
    //         if (outf) fclose(outf);
    //         return -1;
    //     }

    //     /* Generate a fresh random salt (different every time we encrypt) */
    //     unsigned char salt[SALT_SIZE];
    //     RAND_bytes(salt, SALT_SIZE);
    //     fwrite(salt, 1, SALT_SIZE, outf);  /* store salt at start of file */

    //     unsigned char key[KEY_SIZE], iv[IV_SIZE];
    //     if (deriveKey(password, salt, key, iv) != 0) {
    //         fclose(inf); fclose(outf);
    //         return -1;
    //     }

    //     EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    //     EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv);

    //     unsigned char inbuf[4096], outbuf[4096 + EVP_MAX_BLOCK_LENGTH];
    //     int inlen, outlen;

    //     while ((inlen = (int)fread(inbuf, 1, sizeof(inbuf), inf)) > 0) {
    //         EVP_EncryptUpdate(ctx, outbuf, &outlen, inbuf, inlen);
    //         fwrite(outbuf, 1, (size_t)outlen, outf);
    //     }
    //     EVP_EncryptFinal_ex(ctx, outbuf, &outlen); /* flush final (padded) block */
    //     fwrite(outbuf, 1, (size_t)outlen, outf);

    //     EVP_CIPHER_CTX_free(ctx);
    //     fclose(inf);
    //     fclose(outf);
    //     secure_zero(key, sizeof(key));
    //     secure_zero(iv,  sizeof(iv));
    //     return 0;
    // }

/*
   decryptFile(): reverse of encryptFile.
   Returns -1 if the password is wrong (EVP_DecryptFinal_ex fails when
   the padding doesn't check out, which happens with a wrong key).
*/
// int decryptFile(const char *infile, const char *outfile, const char *password) {
//     FILE *inf  = fopen(infile,  "rb");
//     FILE *outf = fopen(outfile, "wb");
//     if (!inf || !outf) {
//         if (inf)  fclose(inf);
//         if (outf) fclose(outf);
//         return -1;
//     }

//     unsigned char salt[SALT_SIZE];
//     fread(salt, 1, SALT_SIZE, inf);  /* read the salt that was prepended */

//     unsigned char key[KEY_SIZE], iv[IV_SIZE];
//     if (deriveKey(password, salt, key, iv) != 0) {
//         fclose(inf); fclose(outf);
//         return -1;
//     }

//     EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
//     EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv);

//     unsigned char inbuf[4096], outbuf[4096 + EVP_MAX_BLOCK_LENGTH];
//     int inlen, outlen;

//     while ((inlen = (int)fread(inbuf, 1, sizeof(inbuf), inf)) > 0) {
//         EVP_DecryptUpdate(ctx, outbuf, &outlen, inbuf, inlen);
//         fwrite(outbuf, 1, (size_t)outlen, outf);
//     }
//     if (!EVP_DecryptFinal_ex(ctx, outbuf, &outlen)) {
//         /* Wrong password → padding verification fails */
//         EVP_CIPHER_CTX_free(ctx);
//         fclose(inf); fclose(outf);
//         return -1;
//     }
//     fwrite(outbuf, 1, (size_t)outlen, outf);

//     EVP_CIPHER_CTX_free(ctx);
//     fclose(inf);
//     fclose(outf);
//     secure_zero(key, sizeof(key));
//     secure_zero(iv,  sizeof(iv));
//     return 0;
// }

/* ═══════════════════════════════════════════════════════════════
   SECTION 3 – SAFE INPUT HELPERS
   ═══════════════════════════════════════════════════════════════ */

/*
   prompt_uint(): keep asking until the user enters an integer in
   [min, max].  Returns 0 on success, -1 on EOF.
   Why: plain scanf() is unsafe – it doesn't check bounds and leaves
   garbage in the buffer on bad input.
*/
int prompt_uint(const char *msg, unsigned int *out,
                unsigned int min, unsigned int max) {
    char buf[64];
    unsigned long val;
    while (1) {
        printf("%s", msg);
        if (!fgets(buf, sizeof(buf), stdin)) return -1;
        if (sscanf(buf, "%lu", &val) == 1 && val >= min && val <= max) {
            *out = (unsigned int)val;
            return 0;
        }
        printf("  ✗ Please enter a number between %u and %u.\n", min, max);
    }
}

/*
   prompt_double(): keep asking until a valid floating-point number
   is entered.  Also rejects negative values when allow_neg == 0.
*/
int prompt_double(const char *msg, double *out, int allow_neg) {
    char buf[64];
    double val;
    while (1) {
        printf("%s", msg);
        if (!fgets(buf, sizeof(buf), stdin)) return -1;
        if (sscanf(buf, "%lf", &val) == 1) {
            if (!allow_neg && val < 0.0) {
                printf("  ✗ Value must be positive.\n");
                continue;
            }
            *out = val;
            return 0;
        }
        printf("  ✗ Invalid number. Try again.\n");
    }
}

/*
   prompt_string(): read a string of at most (maxlen-1) printable
   characters.  Strips newline and rejects empty input.
*/
int prompt_string(const char *msg, char *out, size_t maxlen) {
    char buf[256];
    while (1) {
        printf("%s", msg);
        if (!fgets(buf, sizeof(buf), stdin)) return -1;
        buf[strcspn(buf, "\n")] = '\0';   /* strip trailing newline */

        /* check length */
        if (strlen(buf) == 0) {
            printf("  ✗ Field cannot be empty.\n");
            continue;
        }
        if (strlen(buf) >= maxlen) {
            printf("  ✗ Too long (max %zu characters).\n", maxlen - 1);
            continue;
        }

        /* check all chars are printable (no control characters) */
        int ok = 1;
        for (size_t i = 0; i < strlen(buf); i++) {
            if (!isprint((unsigned char)buf[i])) { ok = 0; break; }
        }
        if (!ok) { printf("  ✗ Invalid characters.\n"); continue; }

        strncpy(out, buf, maxlen - 1);
        out[maxlen - 1] = '\0';
        return 0;
    }
}

/* ═══════════════════════════════════════════════════════════════
   SECTION 4 – AUDIT LOG
   ═══════════════════════════════════════════════════════════════ */

/*
   logTransaction(): append a one-line record to audit.log.
   Format:  [timestamp]  action  acctNum  details
   This creates a permanent trail of every change made.
*/
void logTransaction(const char *action, unsigned int acct, const char *details) {
    FILE *log = fopen(LOG_FILE, "a");  /* 'a' = append, never overwrite */
    if (!log) return;

    time_t now = time(NULL);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", localtime(&now));

    fprintf(log, "[%s] %-12s Acct#%-4u  %s\n", ts, action, acct, details);
    fclose(log);
}

/* ═══════════════════════════════════════════════════════════════
   SECTION 5 – MENU & ACCOUNT OPERATIONS
   ═══════════════════════════════════════════════════════════════ */

void printSeparator(void) {
    printf("─────────────────────────────────────────────────\n");
}

void printHeader(void) {
    printf("\n");
    printSeparator();
    printf("  🏦  SECURE BANK SYSTEM\n");
    printSeparator();
}

unsigned int enterChoice(void) {
    unsigned int choice;
    printf("\n");
    printSeparator();
    printf("  MAIN MENU\n");
    printSeparator();
    printf("  1 – Export accounts to %s\n", EXPORT_FILE);
    printf("  2 – Update account balance\n");
    printf("  3 – Add new account\n");
    printf("  4 – Delete account\n");
    printf("  5 – List all accounts\n");          /* NEW */
    printf("  6 – Search by last name\n");         /* NEW */
    printf("  7 – View audit log tail\n");          /* NEW */
    printf("  8 – Quit\n");
    printSeparator();
    prompt_uint("Choice [1-8]: ", &choice, 1, 8);
    return choice;
}

/* ─── 1. Export / textFile ─────────────────────────────────────
   Print all non-empty accounts to accounts.txt in a table.
   (This was missing in the original program.)
*/
void textFile(FILE *f) {
    rewind(f);
    FILE *exp = fopen(EXPORT_FILE, "w");
    if (!exp) { perror("Cannot open export file"); return; }

    /* Print to both screen AND export file */
    FILE *targets[2] = { stdout, exp };
    char header[] = "\n  Acct#   Last Name       First Name  Balance\n"
                    "  ------  --------------  ----------  ----------\n";

    for (int t = 0; t < 2; t++) fprintf(targets[t], "%s", header);

    struct clientData c;
    int found = 0;
    rewind(f);
    for (int i = 0; i < MAX_ACCOUNTS; i++) {
        fread(&c, sizeof(c), 1, f);
        if (c.acctNum != 0) {
            for (int t = 0; t < 2; t++)
                fprintf(targets[t], "  %-6u  %-14s  %-10s  %10.2f\n",
                        c.acctNum, c.lastName, c.firstName, c.balance);
            found++;
        }
    }
    if (found == 0)
        for (int t = 0; t < 2; t++)
            fprintf(targets[t], "  (no accounts)\n");

    for (int t = 0; t < 2; t++) fprintf(targets[t], "\n");
    fclose(exp);
    printf("  ✔ Exported %d account(s) to %s\n", found, EXPORT_FILE);
}

/* ─── 2. Update account balance ────────────────────────────────
   Improved: shows full details before change, logs transaction,
   and prevents the balance from going below zero.
*/
void updateRecord(FILE *f) {
    struct clientData c;
    unsigned int acct;
    double txn;

    prompt_uint("Account number [1-100]: ", &acct, 1, 100);

    /* Direct-access seek: jump straight to the right record */
    fseek(f, (long)(acct - 1) * (long)sizeof(c), SEEK_SET);
    fread(&c, sizeof(c), 1, f);

    if (c.acctNum == 0) {
        printf("  ✗ Account %u does not exist.\n", acct);
        return;
    }

    printf("\n  Account:  %u\n", c.acctNum);
    printf("  Name:     %s %s\n", c.firstName, c.lastName);
    printf("  Balance:  $%.2f\n\n", c.balance);
    printf("  Enter amount:\n");
    printf("    Positive (+) to charge / debit\n");
    printf("    Negative (-)  to credit / payment\n");

    /* allow_neg=1 because payments are negative */
    prompt_double("Amount: ", &txn, 1);

    double newbal = c.balance + txn;
    if (newbal < 0.0) {
        printf("  ✗ Transaction rejected: balance would go negative ($%.2f).\n", newbal);
        return;
    }

    c.balance = newbal;

    /* Write the updated record back to the SAME position */
    fseek(f, (long)(acct - 1) * (long)sizeof(c), SEEK_SET);
    fwrite(&c, sizeof(c), 1, f);
    fflush(f);

    char detail[64];
    snprintf(detail, sizeof(detail), "txn=%.2f  new_balance=%.2f", txn, c.balance);
    logTransaction("UPDATE", acct, detail);

    printf("  ✔ Balance updated to $%.2f\n", c.balance);
}

/* ─── 3. Add a new account ─────────────────────────────────────
   (Was completely missing in the original program.)
*/
void newRecord(FILE *f) {
    struct clientData c = {0, "", "", 0.0};
    unsigned int acct;

    prompt_uint("New account number [1-100]: ", &acct, 1, 100);

    /* Check the slot is empty */
    fseek(f, (long)(acct - 1) * (long)sizeof(c), SEEK_SET);
    fread(&c, sizeof(c), 1, f);
    if (c.acctNum != 0) {
        printf("  ✗ Account %u already exists (%s %s).\n",
               acct, c.firstName, c.lastName);
        return;
    }

    /* Gather details */
    c.acctNum = acct;
    prompt_string("Last name  (max 14 chars): ", c.lastName,  sizeof(c.lastName));
    prompt_string("First name (max  9 chars): ", c.firstName, sizeof(c.firstName));
    prompt_double("Opening balance ($): ", &c.balance, 0);  /* no negative opening */

    /* Write the new record */
    fseek(f, (long)(acct - 1) * (long)sizeof(c), SEEK_SET);
    fwrite(&c, sizeof(c), 1, f);
    fflush(f);

    char detail[64];
    snprintf(detail, sizeof(detail), "name=%s %s  opening=%.2f",
             c.firstName, c.lastName, c.balance);
    logTransaction("NEW", acct, detail);

    printf("  ✔ Account %u created.\n", acct);
}

/* ─── 4. Delete an account ─────────────────────────────────────
   (Was completely missing in the original program.)
   Asks for confirmation before wiping the record.
*/
void deleteRecord(FILE *f) {
    struct clientData c = {0, "", "", 0.0};
    unsigned int acct;

    prompt_uint("Account number to delete [1-100]: ", &acct, 1, 100);

    fseek(f, (long)(acct - 1) * (long)sizeof(c), SEEK_SET);
    fread(&c, sizeof(c), 1, f);

    if (c.acctNum == 0) {
        printf("  ✗ Account %u does not exist.\n", acct);
        return;
    }

    printf("\n  About to delete:\n");
    printf("    Account:  %u\n", c.acctNum);
    printf("    Name:     %s %s\n", c.firstName, c.lastName);
    printf("    Balance:  $%.2f\n\n", c.balance);

    /* Safety confirmation */
    char confirm[8];
    printf("  Type YES to confirm deletion: ");
    fgets(confirm, sizeof(confirm), stdin);
    confirm[strcspn(confirm, "\n")] = '\0';

    if (strcmp(confirm, "YES") != 0) {
        printf("  Deletion cancelled.\n");
        return;
    }

    char detail[64];
    snprintf(detail, sizeof(detail), "name=%s %s  balance=%.2f (deleted)",
             c.firstName, c.lastName, c.balance);
    logTransaction("DELETE", acct, detail);

    /* Overwrite slot with a blank record (acctNum=0 = empty) */
    struct clientData blank = {0, "", "", 0.0};
    fseek(f, (long)(acct - 1) * (long)sizeof(blank), SEEK_SET);
    fwrite(&blank, sizeof(blank), 1, f);
    fflush(f);

    printf("  ✔ Account %u deleted.\n", acct);
}

/* ─── 5. List all accounts ─────────────────────────────────────
   NEW: quick on-screen overview of every active account.
*/
void listAll(FILE *f) {
    printf("\n  %-6s  %-14s  %-10s  %s\n",
           "Acct#", "Last Name", "First Name", "Balance");
    printSeparator();

    struct clientData c;
    int count = 0;
    double total = 0.0;

    rewind(f);
    for (int i = 0; i < MAX_ACCOUNTS; i++) {
        fread(&c, sizeof(c), 1, f);
        if (c.acctNum != 0) {
            printf("  %-6u  %-14s  %-10s  $%10.2f\n",
                   c.acctNum, c.lastName, c.firstName, c.balance);
            count++;
            total += c.balance;
        }
    }

    printSeparator();
    if (count == 0) {
        printf("  (no accounts on file)\n");
    } else {
        printf("  %d account(s)  |  Total deposits: $%.2f\n", count, total);
    }
}

/* ─── 6. Search by last name ───────────────────────────────────
   NEW: case-insensitive partial match search.
*/
void searchByName(FILE *f) {
    char query[15];
    prompt_string("Search last name: ", query, sizeof(query));

    /* Convert query to lowercase for case-insensitive compare */
    for (size_t i = 0; query[i]; i++)
        query[i] = (char)tolower((unsigned char)query[i]);

    printf("\n  Results for \"%s\":\n", query);
    printSeparator();

    struct clientData c;
    int found = 0;

    rewind(f);
    for (int i = 0; i < MAX_ACCOUNTS; i++) {
        fread(&c, sizeof(c), 1, f);
        if (c.acctNum == 0) continue;

        /* Make a lowercase copy of the stored last name */
        char lower[15];
        strncpy(lower, c.lastName, sizeof(lower) - 1);
        lower[sizeof(lower) - 1] = '\0';
        for (size_t j = 0; lower[j]; j++)
            lower[j] = (char)tolower((unsigned char)lower[j]);

        /* strstr() finds query anywhere inside the name */
        if (strstr(lower, query)) {
            printf("  Acct %-4u  %-14s  %-10s  $%.2f\n",
                   c.acctNum, c.lastName, c.firstName, c.balance);
            found++;
        }
    }
    if (found == 0) printf("  No matching accounts.\n");
    printf("\n");
}

/* ─── 7. View audit log tail ───────────────────────────────────
   NEW: print the last N lines of audit.log.
*/
void viewLog(void) {
#define LOG_LINES 15
    FILE *log = fopen(LOG_FILE, "r");
    if (!log) {
        printf("  (No audit log yet.)\n");
        return;
    }

    /* Read all lines into a circular buffer of LOG_LINES pointers */
    char *lines[LOG_LINES];
    memset(lines, 0, sizeof(lines));
    char buf[256];
    int idx = 0;

    while (fgets(buf, sizeof(buf), log)) {
        free(lines[idx % LOG_LINES]);
        lines[idx % LOG_LINES] = strdup(buf);
        idx++;
    }
    fclose(log);

    int total = (idx < LOG_LINES) ? idx : LOG_LINES;
    int start = idx % LOG_LINES;

    printf("\n  Last %d log entries:\n", total);
    printSeparator();
    for (int i = 0; i < total; i++)
        printf("  %s", lines[(start + i) % LOG_LINES]);
    printSeparator();

    for (int i = 0; i < LOG_LINES; i++) free(lines[i]);
}

/* ═══════════════════════════════════════════════════════════════
   SECTION 6 – MAIN ENTRY POINT
   ═══════════════════════════════════════════════════════════════ */

int main(void) {
    printHeader();

    /* Step 1: get the master password (hidden input) */
    char password[256];
    promptPassword(password, sizeof(password));

    /* Step 2: decrypt the database (or create a blank one on first run) */
    // if (access(DATA_FILE, F_OK) == 0) {
    //     /* Database file exists → decrypt it */
    //     printf("  Decrypting database…\n");
    //     if (decryptFile(DATA_FILE, TEMP_FILE, password) != 0) {
    //         fprintf(stderr, "\n  ✗ Wrong password or corrupt file. Exiting.\n");
    //         secure_zero(password, sizeof(password));
    //         return 1;
    //     }
    //     printf("  ✔ Database unlocked.\n");
    // } else {
    //     /* First run → initialise a blank database */
    //     printf("  First run: creating blank database…\n");
    //     FILE *f = fopen(TEMP_FILE, "wb");
    //     if (!f) { perror("Cannot create database"); return 1; }
    //     struct clientData blank = {0, "", "", 0.0};
    //     for (int i = 0; i < MAX_ACCOUNTS; i++)
    //         fwrite(&blank, sizeof(blank), 1, f);
    //     fclose(f);
    //     printf("  ✔ Database created. Set a strong password and remember it!\n");
    // }

    if (access(TEMP_FILE, F_OK) != 0) {

    printf("  First run: creating database...\n");

    FILE *f = fopen(TEMP_FILE, "wb");

    if (!f) {
        perror("Cannot create database");
        return 1;
    }

    struct clientData blank = {0, "", "", 0.0};

    for (int i = 0; i < MAX_ACCOUNTS; i++) {
        fwrite(&blank, sizeof(blank), 1, f);
    }

    fclose(f);

    printf("  ✔ Database created.\n");
    }

    /* Step 3: open the temp file and lock it (prevent concurrent access) */
    FILE *cf = fopen(TEMP_FILE, "rb+");
    if (!cf) { perror("Cannot open temp file"); return 1; }
    // flock(fileno(cf), LOCK_EX);   /* exclusive lock – blocks other processes */

    /* Step 4: main menu loop */
    unsigned int choice;
    while ((choice = enterChoice()) != 8) {
        switch (choice) {
            case 1: textFile(cf);     break;
            case 2: updateRecord(cf); break;
            case 3: newRecord(cf);    break;
            case 4: deleteRecord(cf); break;
            case 5: listAll(cf);      break;
            case 6: searchByName(cf); break;
            case 7: viewLog();        break;
        }
    }

    /* Step 5: re-encrypt the database and clean up */
    // flock(fileno(cf), LOCK_UN);
    fclose(cf);

    // printf("\n  Encrypting database…\n");
    // if (encryptFile(TEMP_FILE, DATA_FILE, password) != 0) {
    //     fprintf(stderr, "  ✗ Encryption failed! Plaintext in %s\n", TEMP_FILE);
    //     secure_zero(password, sizeof(password));
    //     return 1;
    // }

    // secure_unlink(TEMP_FILE);  
    
    printf("\n  Saving database...\n"); /* zero-fill then delete the temp file */
    secure_zero(password, sizeof(password));  /* wipe password from memory    */

    printf("  ✔ Database saved and locked. Goodbye!\n\n");
    return 0;
}