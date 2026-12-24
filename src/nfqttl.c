#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <stddef.h>
#include <stdint.h>
#include <getopt.h>
#include <string.h>
#define  __USE_MISC 1


#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/in.h>

#include <linux/types.h>
#include <linux/netfilter.h>
#include <errno.h>

#include <libnetfilter_queue/libnetfilter_queue.h>
#include <libnetfilter_queue/libnetfilter_queue_ipv4.h>
#include <libnetfilter_queue/libnetfilter_queue_tcp.h>
#include <src/internal.h>


#include <pwd.h>
#include <fcntl.h>

#include <sys/capability.h>
#include <sys/prctl.h>


#include <sys/poll.h>


#define Version "v15.3.0"

#include <sys/resource.h>
#include <signal.h>
#include <linux/netlink.h>
#include <libnfnetlink/libnfnetlink.h>
#include <time.h>
#include <libmnl/libmnl.h>
#include <limits.h>

static int parse_u32_arg(const char *s, uint32_t min_val, uint32_t max_val, uint32_t *out) {
    if (!s || !*s || *s == '-') return 0;
    errno = 0;
    char *end = NULL;
    unsigned long val = strtoul(s, &end, 0);
    if (errno == ERANGE || end == s || *end != '\0') return 0;
    if (val < min_val || val > max_val) return 0;
    *out = (uint32_t)val;
    return 1;
}

static volatile sig_atomic_t g_running = 1;

static void sig_handler(int sig) {
    (void)sig;
    g_running = 0;
}

struct globalArgs_t {
    uint8_t ttl;
    uint8_t ttlwan;
    uint8_t ttllan;
    uint8_t tos;
    uint16_t queue_num;
    uint16_t daemon;

    uint32_t mark;
    uint32_t uid;

    uint32_t sizepacket;
    char interfacename[64];

    uint16_t index;

    int countpacket;
    int counthttp;
    int countsyn;

    int splittcp;
    int splittcpsizepacket;
    int strict;

    int sock;
} globalArgs;
static const char *optString = "t:n:l:m::s::u::dh?";

static const struct option longOpts[] = {
    { "ttllan", required_argument, NULL, 0 },
    { "sizepacket", required_argument, NULL, 'l' },
    { "mark", optional_argument, NULL, 'm' },
    { "ttl", required_argument, NULL, 't' },
    { "queue-num", required_argument, NULL, 'n' },
    { "split-tcp", optional_argument, NULL, 's' },
    { "uid", optional_argument, NULL, 'u' },
    { "daemon", no_argument, NULL, 'd' },
    { "help", no_argument, NULL, 'h' },
    { "strict", no_argument, NULL, 0 },
    { "splittcpsizepacket", required_argument, NULL, 0 },
    { "countsyn", required_argument, NULL, 0 },
    { "counthttp", required_argument, NULL, 0 },
    { "countpacket", required_argument, NULL, 0 },
    { NULL, no_argument, NULL, 0 }
};

struct countpacket{
    uint8_t notsplit;
    uint32_t countsyn;
    uint32_t counthttp;
    uint32_t count;
    __u32  addr;
    time_t currenttime;
    uint8_t mark;
}countPacket[256];

int checkhost(uint8_t *data, int *len){
	if(data == NULL || len == NULL || *len <= 0){
		return 0;
	}
	if(globalArgs.splittcpsizepacket >= *len){
		return 0;
	}
        for(int i = 0; i + 3 < *len; i++){
                if(data[i] == 'h' || data[i] == 'H'){
                        if((data[i+1] == 't' || data[i+1] == 'T') && (data[i+2] == 't' || data[i+2] == 'T') && (data[i+3] == 'p' || data[i+3] == 'P')){
				if(globalArgs.splittcp == 1){
					for(int n = i; n > 0; n--){
                                                if(n + 2 < *len && data[n] == '.' && (data[n+1]>='a'&&data[n+1]<='z') && (data[n+2]>='a'&&data[n+2]<='z') && (data[n-1]>='0'&&data[n-1]<='z')){
							while(data[n] >= '.' && data[n] <= 'z')n--;
//							printf("name %s\n", data+n+1);
							*len = n;
							if(*len < 1){
								return 0;
							}else return 1;
						}
					}
				}else if(globalArgs.splittcp < *len){
					*len = globalArgs.splittcp;
					return 1;
				}else return 0;
                        }
                }
        }
        return 0;
}

int filtersplit(struct iphdr *iphdr, struct tcphdr *tcphdr, uint8_t *pointer_payload, int *len_payload, uint32_t *mark){
	for(int i = 0; i < 256 ; i++){

		if(i == 255 && countPacket[i].addr != 0){
			for(int n = 0; n < 256; n++){

				if(countPacket[n].currenttime < countPacket[i].currenttime){
					i = n;
//					printf("i %u %u n %u %u\n", i, countPacket[i].currenttime, n, countPacket[n].currenttime);
				}
			}
			countPacket[i].notsplit = 0;
			countPacket[i].count = 0;
			countPacket[i].countsyn = 0;
			countPacket[i].counthttp = 0;
			countPacket[i].currenttime = time(NULL);
			countPacket[i].addr = 0;
		}

		if(countPacket[i].addr == 0){
			countPacket[i].notsplit = 0;
			countPacket[i].count = 0;
			countPacket[i].countsyn = 0;
			countPacket[i].counthttp = 0;
			countPacket[i].addr = iphdr->daddr;
			countPacket[i].currenttime = time(NULL);
		}

		if((uint32_t)countPacket[i].addr == (uint32_t)iphdr->daddr){
			if(countPacket[i].notsplit == 1){
				if(countPacket[i].mark == 1){
					*mark = globalArgs.mark;
				}
				return 0;
			}

			tcphdr->syn ? countPacket[i].countsyn++ : countPacket[i].count++;

			if(countPacket[i].count == 0 && (int)countPacket[i].countsyn > globalArgs.countsyn){
				printf("only syn fin countsyn %u count %u http %u\n", countPacket[i].countsyn, countPacket[i].count, countPacket[i].counthttp);
				printf("addr %hhu.%hhu.%hhu.%hhu\n", (((char*)&countPacket[i].addr)[0]), (((char*)&countPacket[i].addr)[1]), (((char*)&countPacket[i].addr)[2]), *(((char*)&countPacket[i].addr)+3));
				countPacket[i].notsplit = 1;
				if(globalArgs.mark){
					*mark = globalArgs.mark;
					countPacket[i].mark = 1;
				}
				return 0;
			}


			if(((countPacket[i].count - countPacket[i].counthttp) < countPacket[i].counthttp) && tcphdr->fin && countPacket[i].countsyn){
				printf("fin countsyn %u count %u http %u\n", countPacket[i].countsyn, countPacket[i].count, countPacket[i].counthttp);
				printf("addr %hhu.%hhu.%hhu.%hhu\n", (((char*)&countPacket[i].addr)[0]), (((char*)&countPacket[i].addr)[1]), (((char*)&countPacket[i].addr)[2]), *(((char*)&countPacket[i].addr)+3));
				countPacket[i].notsplit = 1;
				if(globalArgs.mark){
					*mark = globalArgs.mark;
					countPacket[i].mark = 1;
				}
				return 0;
			}

			if((countPacket[i].countsyn - countPacket[i].counthttp) < 5 && (int)countPacket[i].count < globalArgs.countpacket && (int)countPacket[i].counthttp > globalArgs.counthttp){
				printf("countsyn %u count %u http %u\n", countPacket[i].countsyn, countPacket[i].count, countPacket[i].counthttp);
				printf("addr %hhu.%hhu.%hhu.%hhu\n", (((char*)&countPacket[i].addr)[0]), (((char*)&countPacket[i].addr)[1]), (((char*)&countPacket[i].addr)[2]), *(((char*)&countPacket[i].addr)+3));
				countPacket[i].notsplit = 1;
				return 0;
			}

			if(checkhost(pointer_payload, len_payload)){
			        countPacket[i].counthttp++;
				return 1;
			}
			break;
		}
	}
	return 0;
}


int splittcp(uint8_t *data, int len, uint32_t *mark, uint32_t index) {
	if(globalArgs.splittcp == 0)
		return 0;
	/* Не доверяем длине пакета из NFQUEUE: VLA и заголовки используют её напрямую. */
	if(data == NULL || len < (int)sizeof(struct iphdr))
		return 0;

	int sock = 0;
	uint8_t newdata[len];
	memcpy(newdata, data, len);
	struct iphdr *iphdr = (struct iphdr *)newdata;
	if(iphdr->ihl < 5 || (size_t)iphdr->ihl * 4 > (size_t)len)
		return 0;

	if(iphdr->protocol != IPPROTO_TCP){
		return 0;
	}

	if(iphdr->ttl != 64 && iphdr->ttl != 128){
		return 0;
	}
	uint16_t iphdrl = iphdr->ihl*4;
	if(len < iphdrl + (int)sizeof(struct tcphdr))
		return 0;
	struct tcphdr *tcphdr = (struct tcphdr *)( newdata + iphdrl);

	uint16_t dport = ntohs(tcphdr->dest);
	if(dport != 443 && dport != 80 && dport)
		return 0;

	int tcphdrl = tcphdr->doff*4;
	if(tcphdr->doff < 5 || len < iphdrl + tcphdrl)
		return 0;
	int allhdrl = iphdrl+tcphdrl;
	int len_payload = len-iphdrl-tcphdrl;
	if(len_payload <= 0)
		return 0;
	int newlen = len-iphdrl-tcphdrl;

	if(filtersplit(iphdr, tcphdr, data + allhdrl, &newlen, mark) == 0) return 0;

	iphdr->tot_len = htons(allhdrl+newlen);

	iphdr->ttl = globalArgs.ttl;
//	iphdr->frag_off = 0;
	nfq_tcp_compute_checksum_ipv4(tcphdr, iphdr);

	struct sockaddr_in si;
	memset(&si, 0, sizeof(si));
	si.sin_family=AF_INET;
	si.sin_port = tcphdr ? tcphdr->dest : 0;
	si.sin_addr.s_addr = iphdr->daddr;
	sock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
	if (sock == -1)	{
		perror("sock");
		return 0;
	}

	if (setsockopt(sock, SOL_SOCKET, SO_MARK, mark, sizeof(*mark)) == -1) {
	        perror("setsockopt not success mark");
	}

	if(index)
		if (setsockopt(sock, SOL_SOCKET, SO_BINDTODEVICE, globalArgs.interfacename, strlen(globalArgs.interfacename)) == -1) {
    			perror("setsockopt bindtodevice");

		}

	if (sendto(sock, (char*)newdata, allhdrl+newlen, 0, (struct sockaddr*)&si, sizeof(struct sockaddr)) == -1) {
		perror("sendto 1");
		close(sock);
		return 0;
	}

	memcpy((char*)newdata+iphdrl+sizeof(struct tcphdr), (char*)data+newlen+allhdrl, len_payload-newlen);

	iphdr->tot_len = htons(len_payload-newlen+iphdrl+sizeof(struct tcphdr));

	tcphdr->seq = htonl(ntohl(tcphdr->seq)+newlen);
	tcphdr->doff = 5;
	nfq_tcp_compute_checksum_ipv4(tcphdr, iphdr);
	int len2 = len_payload-newlen+iphdrl+sizeof(struct tcphdr);

	if(sendto(sock, (char*)newdata, len2, 0, (struct sockaddr*)&si, sizeof(struct sockaddr)) == -1)	{
		perror("sendto 2");
	}
	close(sock);

	return 1;
}



void nfq_ip_set_checksum(struct iphdr *iph) {
	iph->check = 0;
	uint32_t sum = 0;
	uint16_t *ptr = (uint16_t *)iph;
	int len = iph->ihl * 4;
	for (int i = 0; i < len / 2; i++) {
		sum += ptr[i];
	}
	while (sum >> 16) {
		sum = (sum & 0xffff) + (sum >> 16);
	}
	iph->check = (uint16_t)(~sum);
}

static int cb(struct nfq_q_handle *qh, struct nfgenmsg *nfmsg,
              struct nfq_data *nfa, void *data)
{
	(void)nfmsg;
	(void)data;
	int id = 0;
	struct nfqnl_msg_packet_hdr *ph = nfq_get_msg_packet_hdr(nfa);
	uint8_t *newdata;
	int len = nfq_get_payload(nfa, &newdata);

	if (!ph) return 0;
	id = ntohl(ph->packet_id);

	if (len <= 0 || newdata == NULL) {
		return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);
	}

	uint8_t target_ttl = globalArgs.ttl ? globalArgs.ttl : 64;
	uint16_t proto = ntohs(ph->hw_protocol);
	if (proto == 0) {
		uint8_t ip_ver = (newdata[0] >> 4);
		if (ip_ver == 4) proto = 0x0800;
		else if (ip_ver == 6) proto = 0x86dd;
	}

	if (proto == 0x0800) { // IPv4
		if (len < (int)sizeof(struct iphdr)) {
			return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);
		}
		struct iphdr *iphdr = (struct iphdr *) newdata;
		if (iphdr->ihl < 5 || (size_t)iphdr->ihl * 4 > (size_t)len) {
			return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);
		}

		// Фиксация TTL для всех пакетов из NFQUEUE
		iphdr->ttl = target_ttl;
		nfq_ip_set_checksum(iphdr);
		return nfq_set_verdict(qh, id, NF_ACCEPT, len, newdata);
	} else if (proto == 0x86dd) { // IPv6
		if (len < (int)sizeof(struct ip6_hdr)) {
			return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);
		}
		struct ip6_hdr *ip6hdr = (struct ip6_hdr *) newdata;

		// Фиксация Hop Limit для всех пакетов IPv6
		ip6hdr->ip6_hops = target_ttl;
		return nfq_set_verdict(qh, id, NF_ACCEPT, len, newdata);
	}

	return nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);
}
int changeuid(){

        if(prctl(8, 1))
		printf("error prctl\n");
	struct __user_cap_header_struct hdr = {0};
	hdr.version = _LINUX_CAPABILITY_VERSION;
	hdr.pid = getpid();
	struct __user_cap_data_struct data = {0};
	data.effective &= ~CAP_TO_MASK(CAP_IPC_LOCK);
	data.permitted &= ~CAP_TO_MASK(CAP_IPC_LOCK);
	if (capget(&hdr, &data) < 0){
    		printf("capset failed: %m");
		return 1;
	}
	setuid(globalArgs.uid);
	setgid(globalArgs.uid);

        if (capset(&hdr, &data) < 0){
	        printf("capset failed: %m");
		return 1;
	}
	printf("set uid %i \n", getuid());
	return 0;
}

void daemonize_fork()
{
	int pid = fork();
	if (pid == -1)
	{
		perror("fork: ");
		exit(2);
	}
	else if (pid != 0)
		exit(0);
	if (setsid() == -1)
		exit(2);
	if (chdir("/") == -1)
		exit(2);
}

void daemonize_redirect_stdio()
{
	fflush(stdout);
	fflush(stderr);
	int devnull = open("/dev/null", O_RDWR);
	if (devnull >= 0) {
		dup2(devnull, STDIN_FILENO);
		dup2(devnull, STDOUT_FILENO);
		dup2(devnull, STDERR_FILENO);
		if (devnull > STDERR_FILENO) {
			close(devnull);
		}
	} else {
		close(STDIN_FILENO);
		close(STDOUT_FILENO);
		close(STDERR_FILENO);
	}
}


void display_usage(int status)
{
	printf(	"Nfqttl version %s\n"
		"Commands:\n"
		"  -d         --daemon             demonize\n"
		"  -n1-65535  --queue-num=1-65535  queue number, default 6464\n"
		"  -t1-255    --ttl=1-255          set time to live, default 64\n"
		"  -s1-65535  --split-tcp=1-65535  split tcp sequence, default disable\n"
		"  -u1-65535  --uid=1-65535        set uid and gid process\n"
		"             --strict             disable NFQA_CFG_F_FAIL_OPEN\n"
		"  -h         --help               print help\n",
		Version );
	exit(status);
}


int main(int argc, char **argv)
{

	struct nfq_handle *h;
	struct nfq_q_handle *qh;
	int fd;
	int rv;
	static char buf[65536] __attribute__ ((aligned));
	int on = 1;

	globalArgs.ttl = 64;
	globalArgs.ttllan = 65;
	globalArgs.ttlwan = 64;
	globalArgs.index = 0;

	globalArgs.queue_num = 6464;
	globalArgs.uid = 0;
	globalArgs.sizepacket = 32768;

	globalArgs.mark = 0;

	globalArgs.splittcp = 0;
	globalArgs.splittcpsizepacket = 20;
	globalArgs.strict = 0;

	globalArgs.countsyn = 15;
	globalArgs.counthttp = 12;
	globalArgs.countpacket = 40;

	int opt = 0;
	int option_index = 0;
	uint32_t opta;

	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);
	signal(SIGHUP, sig_handler);

	while(1) {
		opt = getopt_long( argc, argv, optString, longOpts, &option_index );
    		if (opt == -1)
        		break;
		switch( opt ) {
			case 't':
				    if(parse_u32_arg(optarg, 1, 255, &opta)){
					    globalArgs.ttl = (uint8_t)opta;
					    globalArgs.ttlwan = (uint8_t)opta;
				    }else{
					    printf("Wrong ttl value: %s\n", optarg);
					    display_usage(EXIT_FAILURE);
				    }
				    break;
			case 'n':
				    if(parse_u32_arg(optarg, 1, 65535, &opta)){
					    globalArgs.queue_num = (uint16_t)opta;
				    }else{
					    printf("Wrong queue number value: %s\n", optarg);
					    display_usage(EXIT_FAILURE);
				    }
				    break;
			case 's':
				    if(optarg){
					    if(parse_u32_arg(optarg, 1, 65535, &opta)){
						    globalArgs.splittcp = (int)opta;
					    }else{
						    printf("Wrong split tcp pakage value: %s\n", optarg);
						    display_usage(EXIT_FAILURE);
					    }
				    }else{
					    globalArgs.splittcp = 1;
				    }
				    break;
			case 'u':
				    if(optarg) {
					    if(parse_u32_arg(optarg, 1, 65535, &opta)){
						    globalArgs.uid = opta;
					    } else{
						    printf("Wrong uid number value: %s\n", optarg);
						    display_usage(EXIT_FAILURE);
					    }
				    }else{
					    globalArgs.uid = 6464;
				    }
    				    break;
			case 'l':
				    if(parse_u32_arg(optarg, 1, 4294967295u, &opta)){
					    globalArgs.sizepacket = opta;
					    printf("sizepacket %u\n", globalArgs.sizepacket);
				    } else{
					    printf("Wrong size value: %s\n", optarg);
					    display_usage(EXIT_FAILURE);
				    }
				    break;

			case 'm':
				if(optarg){
					if(parse_u32_arg(optarg, 1, 4294967295u, &opta)){
						globalArgs.mark = opta;
						printf("mark 0x%x\n", globalArgs.mark);
					} else{
						printf("Wrong mark value: %s\n", optarg);
						display_usage(EXIT_FAILURE);
					}
				} else {
					globalArgs.mark = 0x10000064;
					printf("mark 0x%x\n", globalArgs.mark);
				}
				break;
			case 'd':
				globalArgs.daemon = 1;
    				break;
			case 'h':
				display_usage(EXIT_SUCCESS);
			case '?':
				display_usage(EXIT_FAILURE);
			case 0:
        			if( strcmp( "strict", longOpts[option_index].name ) == 0 ) {
					globalArgs.strict = 1;
					break;
				}
        			if( strcmp( "ttllan", longOpts[option_index].name ) == 0 ) {
				    if(parse_u32_arg(optarg, 1, 255, &opta)){
					    globalArgs.ttllan = (uint8_t)opta;
				    }else{
					    printf("Wrong ttllan value: %s\n", optarg);
					    display_usage(EXIT_FAILURE);
				    }
				    break;
				}
			if( strcmp( "splittcpsizepacket", longOpts[option_index].name ) == 0 ) {
				    if(parse_u32_arg(optarg, 1, 65535, &opta)){
					    globalArgs.splittcpsizepacket = (int)opta;
				    }else{
					    printf("Wrong splittcpsizepacket value: %s\n", optarg);
					    display_usage(EXIT_FAILURE);
				    }
				    break;
				}
			if( strcmp( "countsyn", longOpts[option_index].name ) == 0 ) {
				    if(parse_u32_arg(optarg, 1, 65535, &opta)){
					    globalArgs.countsyn = (int)opta;
				    }else{
					    printf("Wrong countsyn value: %s\n", optarg);
					    display_usage(EXIT_FAILURE);
				    }
				    break;
				}
			if( strcmp( "counthttp", longOpts[option_index].name ) == 0 ) {
				    if(parse_u32_arg(optarg, 1, 65535, &opta)){
					    globalArgs.counthttp = (int)opta;
				    }else{
					    printf("Wrong counthttp value: %s\n", optarg);
					    display_usage(EXIT_FAILURE);
				    }
				    break;
				}
			if( strcmp( "countpacket", longOpts[option_index].name ) == 0 ) {
				    if(parse_u32_arg(optarg, 1, 65535, &opta)){
					    globalArgs.countpacket = (int)opta;
				    }else{
					    printf("Wrong countpacket value: %s\n", optarg);
					    display_usage(EXIT_FAILURE);
				    }
				    break;
				}
				break;
			default:
				display_usage(EXIT_SUCCESS);
		}

	}

	if(globalArgs.daemon == 1) {
		printf("daemonize\n");
		fflush(stdout);
		daemonize_fork();
	}
	if(setpriority(PRIO_PROCESS, getpid(), -20) == -1) {
		printf("set priority notice (non-fatal)\n");
	}
	if(globalArgs.uid){
		if(changeuid()){
			fprintf(stderr, "can't change uid\n");
			exit(1);
		}
	}

	printf("opening library handle\n");
	h = nfq_open();
	if (!h) {
		fprintf(stderr, "error during nfq_open()\n");
		exit(1);
	}
	unsigned int rcvbuf = nfnl_rcvbufsiz(nfq_nfnlh(h), 2097152);
	if (rcvbuf == 0) {
		printf("nfnl_rcvbufsize warning: unable to set 2MB netlink buffer\n");
	}

	printf("unbinding existing nf_queue handler for AF_INET (if any)\n");
	nfq_unbind_pf(h, AF_INET);

	printf("unbinding existing nf_queue handler for AF_INET6 (if any)\n");
	nfq_unbind_pf(h, AF_INET6);

	printf("binding nfnetlink_queue as nf_queue handler for AF_INET\n");
	if (nfq_bind_pf(h, AF_INET) < 0) {
		fprintf(stderr, "warning: nfq_bind_pf AF_INET returned status < 0\n");
	}

	printf("binding nfnetlink_queue as nf_queue handler for AF_INET6\n");
	if (nfq_bind_pf(h, AF_INET6) < 0) {
		fprintf(stderr, "warning: nfq_bind_pf AF_INET6 returned status < 0\n");
	}

	printf("binding this socket to queue '%u'\nchange ttl to '%hhu'\nSplit tcp package '%i'\n",
		globalArgs.queue_num, globalArgs.ttl, globalArgs.splittcp);

	qh = NULL;
	for (int retry = 0; retry < 10; retry++) {
		qh = nfq_create_queue(h, globalArgs.queue_num, &cb, NULL);
		if (qh) break;
		usleep(200000); // 200ms задержка на освобождение сокета ядром EBUSY
	}

	if (!qh) {
		fprintf(stderr, "error during nfq_create_queue(): socket busy or kernel ref rejected\n");
		exit(1);
	}

	printf("setting copy_packet mode\n");
	if (nfq_set_mode(qh, NFQNL_COPY_PACKET, 0xffff) < 0) {
		fprintf(stderr, "can't set packet_copy mode\n");
		exit(1);
	}
	nfq_set_queue_maxlen(qh, 4096);
	if (!globalArgs.strict) {
		if (nfq_set_queue_flags(qh, NFQA_CFG_F_FAIL_OPEN, NFQA_CFG_F_FAIL_OPEN) < 0) {
			printf("nfq_set_queue_flags fail-open notice (non-fatal)\n");
		}
	} else {
		printf("strict mode: NFQA_CFG_F_FAIL_OPEN disabled\n");
	}

	fd = nfq_fd(h);
        
	if(setsockopt(fd, SOL_NETLINK, NETLINK_NO_ENOBUFS, &on, sizeof(int)) == -1){
		printf("NETLINK_NO_ENOBUFS notice (non-fatal)\n");
	}

	printf("Waiting for packets (queue %u)...\n", globalArgs.queue_num);
	if (globalArgs.daemon == 1) {
		daemonize_redirect_stdio();
	}
	while (g_running) {
		if ((rv = recv(fd, buf, sizeof(buf), 0)) >= 0) {
			int r = nfq_handle_packet(h, buf, rv);
			if (r) printf("nfq_handle_packet %i rv %i\n", r, rv);
			continue;
		}
		if (rv < 0 && errno == ENOBUFS) {
			continue;
		}
		if (rv < 0 && errno == EINTR) {
			continue;
		}
		perror("recv failed or terminated");
		break;
	}

	printf("unbinding from queue %u\n", globalArgs.queue_num);
	nfq_destroy_queue(qh);

	printf("closing library handle\n");
	nfq_close(h);

	exit(0);
}
