typedef unsigned long u64;
typedef long s64;
#define SYS_openat 56
#define SYS_close 57
#define SYS_write 64
#define SYS_readlinkat 78
#define SYS_fcntl 25
#define SYS_prctl 167
#define SYS_execve 221
#define AT_FDCWD -100
#define KSU_PRCTL_OPTION 0xDEADBEEFUL
#define KSU_PRCTL_CMD_GET_FD 100UL
#define O_WRONLY 1
#define O_CREAT 64
#define O_APPEND 1024
#define O_RDONLY 0
static long sys6(long n, long a, long b, long c, long d, long e, long f)
{
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory");
    return x0;
}
static long sys3(long n, long a, long b, long c){ return sys6(n,a,b,c,0,0,0); }
static long sys2(long n, long a, long b){ return sys6(n,a,b,0,0,0,0); }
static long sys1(long n, long a){ return sys6(n,a,0,0,0,0,0); }
static int slen(const char *s){ int n=0; while(s && s[n]) n++; return n; }
static int scmp(const char *a,const char *b){ while(*a && *a==*b){a++;b++;} return (unsigned char)*a-(unsigned char)*b; }
static void scopy(char *d,const char *s,int cap){ int i=0; if(cap<=0)return; while(s[i] && i<cap-1){d[i]=s[i];i++;} d[i]=0; }
static void append(char *buf,int *pos,const char *s,int cap){ while(*s && *pos<cap-1) buf[(*pos)++]=*s++; buf[*pos]=0; }
static void append_hex(char *buf,int *pos,u64 v,int cap){ const char *h="0123456789abcdef"; char t[20]; int n=0; if(!v){append(buf,pos,"0",cap);return;} while(v&&n<20){t[n++]=h[v&15];v>>=4;} while(n>0&&*pos<cap-1) buf[(*pos)++]=t[--n]; buf[*pos]=0; }
static int logfd=-1;
static void dlog(const char *a,const char *b,u64 v,const char *c)
{
    char buf[512]; int p=0;
    if(logfd<0) logfd=(int)sys6(SYS_openat,AT_FDCWD,(long)"/data/user/0/me.weishu.kernelsu/ksu_launcher.log",O_WRONLY|O_CREAT|O_APPEND,0644,0,0);
    if(logfd<0) logfd=(int)sys6(SYS_openat,AT_FDCWD,(long)"/data/local/tmp/ksu_launcher.log",O_WRONLY|O_CREAT|O_APPEND,0644,0,0);
    if(logfd<0) return;
    append(buf,&p,a,512); if(b) append(buf,&p,b,512); append(buf,&p," v=0x",512); append_hex(buf,&p,v,512); if(c) append(buf,&p,c,512); append(buf,&p,"\n",512);
    sys3(SYS_write,logfd,(long)buf,p);
}
void c_main(u64 *sp)
{
    long argc=(long)sp[0];
    char **argv=(char**)(sp+1);
    char **envp=argv+argc+1;
    char exe[256], target[300], orig[256];
    long n; int fd=-1; u64 reply=0; long rc;
    dlog("start", "argc", (u64)argc, "");
    if(argc>0 && argv[0]) scopy(orig,argv[0],sizeof(orig)); else orig[0]=0;
    n=sys6(SYS_readlinkat,AT_FDCWD,(long)"/proc/self/exe",(long)exe,sizeof(exe)-1,0,0);
    if(n>0 && n<(long)sizeof(exe)){
        int slash=-1,i; exe[n]=0; for(i=0;i<n;i++) if(exe[i]=='/') slash=i;
        if(slash>=0){ int p=0; for(i=0;i<=slash;i++) target[p++]=exe[i]; scopy(target+p,"ksud.real",(int)sizeof(target)-p); }
        else scopy(target,"/data/adb/ksu/bin/ksud.real",sizeof(target));
    } else scopy(target,"/data/adb/ksu/bin/ksud.real",sizeof(target));
    if(argc>0 && argv[0] && slen(argv[0])>=slen("me.weishu.kernelsu")) scopy(argv[0],"me.weishu.kernelsu",slen(argv[0])+1);
    rc=sys6(SYS_prctl,KSU_PRCTL_OPTION,KSU_PRCTL_CMD_GET_FD,(long)&fd,0,(long)&reply,0);
    dlog("prctl", "rc", (u64)(-rc), "");
    dlog("prctl", "reply", reply, "");
    dlog("prctl", "fd", (u64)(unsigned)fd, "");
    if(reply!=KSU_PRCTL_OPTION || fd<0){ dlog("fail","prctl",0,""); sys1(93,1); }
    sys3(SYS_fcntl,(long)fd,2,0);
    dlog("exec", "target", (u64)slen(target), target);
    sys3(SYS_execve,(long)target,(long)argv,(long)envp);
    dlog("exec-fail","target",(u64)slen(target),target);
    sys3(SYS_execve,(long)"/data/adb/ksu/bin/ksud.real",(long)argv,(long)envp);
    dlog("exec-fail-fallback","",0,"");
    sys1(93,127);
}
