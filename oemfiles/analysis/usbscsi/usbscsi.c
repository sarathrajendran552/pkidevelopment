#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <libusb-1.0/libusb.h>

#define VID 0x2ccf
#define PID 0x080a
#define EP_OUT 0x03
#define EP_IN  0x84

static int bulk_out(libusb_device_handle *h, const void *buf, int len){
    int transferred=0;
    int r=libusb_bulk_transfer(h, EP_OUT, (unsigned char*)buf, len, &transferred, 5000);
    if(r || transferred!=len){ fprintf(stderr,"bulk_out r=%d transferred=%d/%d\n",r,transferred,len); return -1;}
    return 0;
}
static int bulk_in(libusb_device_handle *h, void *buf, int len){
    int transferred=0;
    int r=libusb_bulk_transfer(h, EP_IN, (unsigned char*)buf, len, &transferred, 5000);
    if(r){ fprintf(stderr,"bulk_in r=%d transferred=%d/%d\n",r,transferred,len); return -1;}
    return transferred;
}
static int hexval(unsigned char c){
    if(c>='0' && c<='9') return c-'0';
    if(c>='a' && c<='f') return c-'a'+10;
    if(c>='A' && c<='F') return c-'A'+10;
    return -1;
}
int main(int argc, char **argv){
    if(argc<2 || argc>5){ fprintf(stderr,"usage: %s <cdb hex bytes> [inlen] [outfile] [infile]\n",argv[0]); return 2; }
    unsigned char cdb[16]; memset(cdb,0,sizeof(cdb)); int cdb_len=0;
    /* Accept contiguous hex, colon-separated bytes, whitespace-separated
       bytes, or a mix. Every byte must be exactly two hex digits; reject
       malformed input instead of silently truncating or shifting the CDB. */
    unsigned char *p=(unsigned char*)argv[1];
    while(*p){
        while(*p==':' || *p==' ' || *p=='\t' || *p=='\n' || *p=='\r') p++;
        if(!*p) break;
        int hi=hexval(p[0]), lo=hexval(p[1]);
        if(hi<0 || lo<0){ fprintf(stderr,"bad cdb at '%s'\n",p); return 2; }
        if(cdb_len>=16){ fprintf(stderr,"bad cdb: too many bytes\n"); return 2; }
        cdb[cdb_len++]=(unsigned char)((hi<<4)|lo);
        p+=2;
    }
    int inlen = (argc>=3)? atoi(argv[2]) : 0;
    int outlen = (argc>=5)? ({ FILE *f=fopen(argv[4],"rb"); if(!f){perror("infile"); return 1;} fseek(f,0,SEEK_END); long n=ftell(f); fseek(f,0,SEEK_SET); fclose(f); (int)n; }) : 0;
    if(cdb_len<6 || cdb_len>16){ fprintf(stderr,"bad cdb\n"); return 2; }
    libusb_context *ctx=NULL; libusb_device_handle *h=NULL;
    int r=libusb_init(&ctx); if(r){fprintf(stderr,"libusb_init %d\n",r); return 1;}
    h=libusb_open_device_with_vid_pid(ctx, VID, PID);
    if(!h){ fprintf(stderr,"device not found\n"); return 1; }
    int attached=0;
    if(libusb_kernel_driver_active(h,0)==1){
        r=libusb_detach_kernel_driver(h,0);
        if(r){ fprintf(stderr,"detach kernel driver r=%d\n",r); libusb_close(h); return 1; }
        attached=1;
    }
    r=libusb_claim_interface(h,0);
    if(r){ fprintf(stderr,"claim interface r=%d\n",r); if(attached) libusb_attach_kernel_driver(h,0); libusb_close(h); return 1; }
    unsigned int tag=0x12345678;
    int datalen = inlen ? inlen : outlen;
    unsigned char cbw[31]; memset(cbw,0,sizeof(cbw));
    cbw[0]='U'; cbw[1]='S'; cbw[2]='B'; cbw[3]='C';
    cbw[4]=tag&0xff; cbw[5]=(tag>>8)&0xff; cbw[6]=(tag>>16)&0xff; cbw[7]=(tag>>24)&0xff;
    cbw[8]=datalen&0xff; cbw[9]=(datalen>>8)&0xff; cbw[10]=(datalen>>16)&0xff; cbw[11]=(datalen>>24)&0xff;
    cbw[12]= inlen ? 0x80 : 0x00;
    cbw[13]=0; cbw[14]=cdb_len;
    memcpy(cbw+15,cdb,cdb_len);
    int ret=1; unsigned char *data=NULL;
    if(bulk_out(h,cbw,31)) goto out;
    if(outlen){
        FILE *f=fopen(argv[4],"rb"); if(!f){perror("infile"); goto out;}
        data=malloc(outlen); if(fread(data,1,outlen,f)!=(size_t)outlen){perror("fread"); fclose(f); free(data); goto out;} fclose(f);
        if(bulk_out(h,data,outlen)){ free(data); goto out; } free(data); data=NULL;
    }
    if(inlen){
        data=calloc(1,inlen); if(!data) goto out;
        int got=bulk_in(h,data,inlen);
        if(got<0){ free(data); goto out; }
        fprintf(stderr,"data_in got=%d/%d\n",got,inlen);
        if(argc>=4 && strcmp(argv[3],"-")!=0){ FILE *f=fopen(argv[3],"wb"); if(f){fwrite(data,1,got,f); fclose(f);} }
        else { printf("DATA"); for(int i=0;i<got;i++) printf(" %02x",data[i]); printf("\n"); }
        free(data); data=NULL;
    }
    unsigned char csw[13]; memset(csw,0,sizeof(csw));
    int got=bulk_in(h,csw,13);
    if(got!=13){ fprintf(stderr,"csw got=%d\n",got); goto out; }
    unsigned int sig=csw[0]|(csw[1]<<8)|(csw[2]<<16)|(csw[3]<<24);
    unsigned int rtag=csw[4]|(csw[5]<<8)|(csw[6]<<16)|(csw[7]<<24);
    unsigned int residue=csw[8]|(csw[9]<<8)|(csw[10]<<16)|(csw[11]<<24);
    fprintf(stderr,"CSW sig=%08x tag=%08x residue=%u status=%u\n",sig,rtag,residue,csw[12]);
    if(sig==0x53425355 && rtag==tag){ ret=(csw[12]==0)?0:3; if(csw[12]==1) {
        fprintf(stderr,"SCSI CHECK CONDITION\n");
        unsigned int tag2=tag+1; unsigned char cbw2[31]; memset(cbw2,0,sizeof(cbw2));
        cbw2[0]='U'; cbw2[1]='S'; cbw2[2]='B'; cbw2[3]='C';
        cbw2[4]=tag2&0xff; cbw2[5]=(tag2>>8)&0xff; cbw2[6]=(tag2>>16)&0xff; cbw2[7]=(tag2>>24)&0xff;
        cbw2[8]=18; cbw2[12]=0x80; cbw2[14]=6; cbw2[15]=0x03; cbw2[19]=18;
        if(bulk_out(h,cbw2,31)==0){
            unsigned char sd[18]; memset(sd,0,sizeof(sd)); int g=bulk_in(h,sd,18);
            if(g>0){ printf("SENSE"); for(int i=0;i<g;i++) printf(" %02x",sd[i]); printf("\n"); }
            unsigned char csw2[13]; if(bulk_in(h,csw2,13)==13) fprintf(stderr,"SENSE CSW status=%u\n",csw2[12]);
        }
    } }
out:
    libusb_release_interface(h,0);
    if(attached){ r=libusb_attach_kernel_driver(h,0); fprintf(stderr,"reattach=%d\n",r); }
    libusb_close(h);
    libusb_exit(ctx);
    return ret;
}
