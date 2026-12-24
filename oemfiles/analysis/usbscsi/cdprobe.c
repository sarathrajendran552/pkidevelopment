#include <unistd.h>
#include <stdio.h>
#include <fcntl.h>
#include <string.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <linux/cdrom.h>
int main(){
 int fd=open("/dev/sr0",O_RDONLY|O_NONBLOCK);
 if(fd<0){perror("open");return 1;}
 unsigned char cdb[10]={0xfe,0x45,0x50,0x41,0x53,0x01,0,0,0,0};
 unsigned char buf[2048]; memset(buf,0,sizeof(buf));
 struct request_sense sense; memset(&sense,0,sizeof(sense));
 struct cdrom_generic_command cgc; memset(&cgc,0,sizeof(cgc));
 memcpy(cgc.cmd,cdb,10); cgc.buffer=buf; cgc.buflen=sizeof(buf); cgc.sense=&sense; cgc.data_direction=CGC_DATA_READ; cgc.quiet=0; cgc.timeout=5;
 int r=ioctl(fd,CDROM_SEND_PACKET,&cgc);
 printf("r=%d errno=%d (%s) stat=%d sensekey=%02x asc=%02x ascq=%02x\n",r,errno,strerror(errno),cgc.stat,sense.sense_key,sense.asc,sense.ascq);
 printf("data:"); for(int i=0;i<32;i++) printf(" %02x",buf[i]); printf("\n");
 close(fd); return 0;
}
