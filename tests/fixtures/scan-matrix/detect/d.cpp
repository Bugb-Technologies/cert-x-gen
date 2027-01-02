// @id: d-cpp
// @name: d cpp
// @severity: high
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
int main(){ char host[256]; const char *h=getenv("CERT_X_GEN_TARGET_HOST"), *p=getenv("CERT_X_GEN_TARGET_PORT"); int s=socket(AF_INET,SOCK_STREAM,0); struct sockaddr_in a={0}; a.sin_family=AF_INET; a.sin_port=htons(atoi(p)); inet_pton(AF_INET,h,&a.sin_addr); connect(s,(struct sockaddr*)&a,sizeof a); const char *q="GET /debug HTTP/1.0\r\n\r\n"; write(s,q,strlen(q)); char b[4096]; int n=0,r; while((r=read(s,b+n,sizeof(b)-1-n))>0) n+=r; b[n]=0; puts(strstr(b,"CXG-MARKER")?"[{\"title\":\"debug page\",\"severity\":\"high\",\"description\":\"marker\"}]":"[]"); return 0; }
