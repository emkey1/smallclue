#ifndef SMALLCLUE_CHECKSUM_APP_H
#define SMALLCLUE_CHECKSUM_APP_H

int smallclueMd5sumCommand(int argc, char **argv);
int smallclueSha1sumCommand(int argc, char **argv);
int smallclueSha224sumCommand(int argc, char **argv);
int smallclueSha256sumCommand(int argc, char **argv);
int smallclueSha384sumCommand(int argc, char **argv);
int smallclueSha512sumCommand(int argc, char **argv);
int smallclueCksumCommand(int argc, char **argv);

/* Before a tool's first use of libcrypto. */
void smallclueStartCrypto(void);

#endif /* SMALLCLUE_CHECKSUM_APP_H */
