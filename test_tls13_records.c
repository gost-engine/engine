/*
 * Test the protected records of TLS 1.3 with the GOST cipher suites: the
 * control examples of RFC 9367, Appendix A (MGM with the TLSTREE keys), and
 * the numbers of the records where each suite changes the key.
 *
 * Contents licensed under the terms of the OpenSSL license
 * See https://www.openssl.org/source/license.html for details
 */

#include <stdio.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/engine.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/provider.h>

#include "gost_gost2015.h"
#include "gost_lcl.h"

#define MAX_PLAINTEXT 0x4001
#define MAX_TAG 16

struct suite {
    const char *cipher;
    const char *tlstree_mode;
    size_t nonce_len;
    size_t tag_len;
};

/* TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S */
static const struct suite kuznyechik_mgm_s = {
    SN_kuznyechik_mgm, "strong", 16, 16
};

/* TLS_GOSTR341112_256_WITH_MAGMA_MGM_L */
static const struct suite magma_mgm_l = {
    SN_magma_mgm, "light", 8, 8
};

/* The other two suites are not in the examples of RFC 9367 */
static const struct suite kuznyechik_mgm_l = {
    SN_kuznyechik_mgm, "light", 16, 16
};
static const struct suite magma_mgm_s = {
    SN_magma_mgm, "strong", 8, 8
};

/* The keys before TLSTREE: server_write_key, client_write_key */
static const char ex1_server_write_key_hs[] =
    "e13764b54b9e1b47d43398d6d216df24c289a396ab6c5b524bbb9c06f39fef01";
static const char ex1_server_write_key_ap[] =
    "475e4c514cc6318c3a5f000f1265bd1ab5f0de1af357ed0079ec5ff0afbd030c";
static const char ex1_client_write_key_hs[] =
    "581688d76efe122bb55f62b38ef01bcc8c88db83e9ea4d55d3898c53721fc384";
static const char ex1_client_write_key_ap[] =
    "7be64e2c12787b5b8c8756c43d92faef64f15a3a3c1081ad34bca506f0322415";
static const char ex2_server_write_key_hs[] =
    "db619b58f4411e334f07eac77cefefca7841f54088b8d0d5ce6a62c98285c681";
static const char ex2_client_write_key_hs[] =
    "df66601eddd64e961dfc7dd0212ef225c00533e6daa4ad24185ebeb224b546b8";
static const char ex2_server_write_key_ap[] =
    "15d92c5147b21310ededf55b3d7ab776817d6fe2fcf230d7e3f29275f6e241ec";
static const char ex2_client_write_key_ap[] =
    "ebd271de19fee18bb1998f69af5b6ae18958e8d3702f12fbb5b03f6fd691fefa";

/*
 * The large records are 1024 zero bytes of data, the record type and the
 * padding; only the beginning and the end of them are published.
 */
static const struct record {
    const char *name;
    const struct suite *suite;
    const char *key;
    const char *nonce;
    unsigned char seqnum;
    const char *header;
    const char *plaintext;      /* TLSInnerPlaintext, NULL for a large one */
    size_t length;              /* of the large TLSInnerPlaintext */
    const char *record;         /* encrypted_record or its beginning */
    const char *record_end;     /* NULL if the record is complete */
} records[] = {
    {
        .name = "A.1.2 server handshake record 0",
        .suite = &kuznyechik_mgm_s,
        .key = ex1_server_write_key_hs,
        .nonce = "6969ffaaa4525281eebbeb4cbd0b640e",
        .seqnum = 0,
        .header = "1703030017",
        .plaintext = "08000002000016",
        .record = "940e5d2c753ae5febd20012cc9e3eb24a379841e02abbe",
    },
    {
        .name = "A.1.2 server handshake record 1",
        .suite = &kuznyechik_mgm_s,
        .key = ex1_server_write_key_hs,
        .nonce = "6969ffaaa4525281eebbeb4cbd0b640f",
        .seqnum = 1,
        .header = "1703030166",
        .plaintext = "0b0001510000014d000148308201443081f2a00302010202023039300a06082a"
                     "85030701010302301b3119301706035504031310676f73742e6578616d706c65"
                     "2e636f6d301e170d3230303232383131303833375a170d333030323235313130"
                     "3833375a301b3119301706035504031310676f73742e6578616d706c652e636f"
                     "6d305e301706082a85030701010101300b06092a850307010201010203430004"
                     "40f383cee83048b4eb14c71a7f6de44a37ce11a6ac1750f1cfb8dad8a38ccdd8"
                     "fd06656f7cfc075f4083c3716221478f1ee24c6b1b70cce3c72afd2ace65c775"
                     "bca321301f301d0603551d0e04160414f330fa7166df095af3a073bc3b8ea356"
                     "d7dfac71300a06082a85030701010302034100ab2eda23f49b48623b0cff5906"
                     "b7dd3c23b473570b296a0871dd15ef9a33201b97904a5cfa6c931c5473dc0c5a"
                     "5f2fbb2e50cf587ae27c4d8e52eb80189dd08b000016",
        .record = "f57944fe9a599a76e7fe9c26e3fce5bbac4ddcf68ef2e77624e33e80b6743e39"
                  "10502ee419a219b3bb6a1712d15458bb897d3dac7a48769945c89237dfb86620"
                  "cc31c456b4374b075905e42ab53337423463819982dc6d76a067c4fd83bd3e47"
                  "9cd9b7fd2926a5a63b1e88b1525db976c7f409190f955ae9f0ac5f976a471f23"
                  "675deb9b24e162d24f494ecdc483a0707129f3bd17d0fac4944f2b3bf140d616"
                  "d654709297495b23898893b211505856eec1a96bc4dcf78a016798e5500d662c"
                  "54a74bdf6a7f300ac9b72299b4f15f6f449f396ce1d0c9243cbc1c86becd5cab"
                  "bfdf50197b7aff4be903d7e3311b729bc32d09d2d0dce06622985ae037dc2f87"
                  "cb0c492f2d5106b259cc86e227cc8338c1df6c63576b17db9655fd255f156e1f"
                  "4f767fafb74471731e4225256818de9464218263d7cf7b87eb5222e76de6c951"
                  "e462ccccc53e06387bb4fedefd34b9c13ab4ee3d49057cd2672f852a5f692408"
                  "29b92341cdc9",
    },
    {
        .name = "A.1.2 server handshake record 2",
        .suite = &kuznyechik_mgm_s,
        .key = ex1_server_write_key_hs,
        .nonce = "6969ffaaa4525281eebbeb4cbd0b640c",
        .seqnum = 2,
        .header = "1703030059",
        .plaintext = "0f000044070a0040a0aa13915c5b80c602e2fd85804f992c771597ad37857ad6"
                     "bc2a9d7bc5febec37c7294baa23cf69d03e4710bd70813fdac596bc158e756bd"
                     "371c442e9522de8716",
        .record = "52631d5bfdf48254bdfb5f9e02a6a5270163bce1e0d818e8d74176535c6cdd25"
                  "2de065ae77984a65adba036d59cf45b9a0047babccd0b28044d34bcfd09e6e46"
                  "27044b26fe5ca734fcb08607146f41a871c3f95384b48adabc",
    },
    {
        .name = "A.1.2 server handshake record 3",
        .suite = &kuznyechik_mgm_s,
        .key = ex1_server_write_key_hs,
        .nonce = "6969ffaaa4525281eebbeb4cbd0b640d",
        .seqnum = 3,
        .header = "1703030035",
        .plaintext = "14000020e0baa33614e069697e4dfab071b9725773f8fe1a326a662d0f52309b"
                     "45b6e03116",
        .record = "57b1706c4918f67eacca457f7d5b537cce5036b4004c778022b97ee802320398"
                  "119404506680add7d6a6cd7c8153b7553c6e646ad6",
    },
    {
        .name = "A.1.2 server application record 0",
        .suite = &kuznyechik_mgm_s,
        .key = ex1_server_write_key_ap,
        .nonce = "2fe91f7118354026317e1ab4d82217b8",
        .seqnum = 0,
        .header = "1703030028",
        .plaintext = "48454c4f20676f73742e6578616d706c652e636f6d0d0a17",
        .record = "abb8c372c79681dce5c3c909dd039d598161fd3e6ce5d6f9ca5715bd6b5c1824"
                  "7fb26ac1ab396a4e",
    },
    {
        .name = "A.1.2 client handshake record 0",
        .suite = &kuznyechik_mgm_s,
        .key = ex1_client_write_key_hs,
        .nonce = "439a07453d0bea0c1d1beb738eb5b8dd",
        .seqnum = 0,
        .header = "1703030035",
        .plaintext = "14000020085fc7fd79b6d111cd8d3ff6b23a065a7af7a6387342a5f3576814cd"
                     "004719d216",
        .record = "c9c65eaab4a80e04849a122eb0cc26a9ca6b5dd4db7ad6813949f629fc09e052"
                  "2ff7acdbba93926c20008b8cce8654227b31d439f8",
    },
    {
        .name = "A.1.2 server application record 1",
        .suite = &kuznyechik_mgm_s,
        .key = ex1_server_write_key_ap,
        .nonce = "2fe91f7118354026317e1ab4d82217b9",
        .seqnum = 1,
        .header = "170303004a",
        .plaintext = "0400003500093a80868686860800000000000000000020888888888888888888"
                     "8888888888888888888888888888888888888888888888000016",
        .record = "ca6688a5dc22208dc8a8de7e597292e3cb5d454945b8f06c7c50f1823d7b6bb0"
                  "021178ae3adb2de3994539fd696945cfaa6919f3f1294cd41ed2a8ea75302869"
                  "acb994f3920b09d67186",
    },
    {
        .name = "A.1.2 server application record 2",
        .suite = &kuznyechik_mgm_s,
        .key = ex1_server_write_key_ap,
        .nonce = "2fe91f7118354026317e1ab4d82217ba",
        .seqnum = 2,
        .header = "1703034011",
        .length = 16385,
        .record = "9b3ad6939f05a403eeb1a636e13989d91cca6a45be5b7cb5c980020627a1b2ad"
                  "34ac4b5aae5bd445c91c28325e4c7149188d55ef27016d80af440704820bce22"
                  "ce501ea619a4ff7cd9f722a28391ce8bb86bf87d5a85555bef59a9c9a1572f38"
                  "114e64fd04a0db2e1787a585ea51dcabb95dafb73d0b3fe3f0702c5e1aa01571"
                  "17d884783e5e6113f6ca8352f6cf49f9db3b3dab380bfd7be04b0a",
        .record_end = "64e7027d926e0f95ab7f133b5921f996a81eb67b78449dd32f4511e013206524"
                      "ad4afacf0b1c1622282cb20a965e670cc9a17e13f343af3825afd58b06915bdc"
                      "9e49477f02830694f5ac7cc99c887f62cdaaef0053766fb12bc9a082c157c347"
                      "21c5400c376088a660ee4329ed645d7c07d4da1abdf6f9a1b9d51bf3e09cfcc1"
                      "a59cd96f07fc9acf004ea1b20e6bbdad7bbf0c9e2a1b",
    },
    {
        .name = "A.1.2 server application record 3",
        .suite = &kuznyechik_mgm_s,
        .key = ex1_server_write_key_ap,
        .nonce = "2fe91f7118354026317e1ab4d82217bb",
        .seqnum = 3,
        .header = "1703034011",
        .length = 16385,
        .record = "f06c5032f8a7ad58ced14d5383ed969e628de4f35cf9b6fcf5047d9b02261f56"
                  "f724de961f8ff9c27ae76fbac0a18e96aa30ca7d8ebad5b5135a0962515cc4f2"
                  "a16ebab9a08886ed4efd9dfaec158f94efb0f90725c9114d9d8d904a18abf184"
                  "e74b07150b2f2f27cb8032064943c95711e480e4f4fce8e9f020d5c90489e734"
                  "aea10d91c7097aec8cd6d5e3eec764b0cd447fc07735f0f8d9d490",
        .record_end = "3a79e7b3bcfd2b2478092911073a7cc96ac626c30dd0a5612dbbff26e35af0bb"
                      "5cec24eed391100533fb999d4873ed5d5e4693c5eedc3ecc3c6eff041b0a7f42"
                      "25a1092f4aadd9a508c7a56cb13a3f33e844e28c8adcd45250f4ee29834c5caa"
                      "c50b5ebf94501785664e78ae9b5fdbfadf730ded97985d659135f5dabad883ff"
                      "ac6046a0f629881f76147646d8e2a8673b14295621f7",
    },
    {
        .name = "A.1.2 server application record 8",
        .suite = &kuznyechik_mgm_s,
        .key = ex1_server_write_key_ap,
        .nonce = "2fe91f7118354026317e1ab4d82217b0",
        .seqnum = 8,
        .header = "1703034011",
        .length = 16385,
        .record = "e3df00f169a76fa19fe55fa304e0a5525a28fdbd3dd4ca654b89140efd69e263"
                  "28a65a77f5d8b2e2f73568f7a677e5df8d225faa8ed5fed98f09963ff1e82161"
                  "81595e9fa6989ccabc2150ca668d70ea8cb6f62bcc528d26b52fb27ab70f194a"
                  "30e5c9085d9323d38745093070d1565052468045f3398dc5bf93d6a983956e1d"
                  "3077337b773daf4b9a6ba5bc569a251d34fe23df7b9343a0550094",
        .record_end = "2b516ee4a4971fd26efb9293981435e9fcc560b618b8ed0a52589e7342c25325"
                      "11c3d7c145559b8119bc02cb22cbf1eb915578e8468806b2d0728c591b617354"
                      "cc47d51ff2363197a559018ad3498846ad167dd086bd12ef52179d45abf06c28"
                      "97b0c1d8aad49413e0ccc086586d537a296f9ceeb7e7e1dd2537540232c6bd71"
                      "619fc93bae3fd8b0c95ea9915b6127b99f87884541f7",
    },
    {
        .name = "A.1.2 server application record 9",
        .suite = &kuznyechik_mgm_s,
        .key = ex1_server_write_key_ap,
        .nonce = "2fe91f7118354026317e1ab4d82217b1",
        .seqnum = 9,
        .header = "1703034011",
        .length = 16385,
        .record = "4afcd1257e2c8d4626bc0bfbb30f2f9ca57a9d0dec090b4248caaddfe7aa4aeb"
                  "770f285384fea308cade2eef318148c2bed4870abee1955cca41ce8344c3eda4"
                  "7c2512cdd19fd54c7e0260bbc7bd8dd1ee9d4ebadd3d7915d0a029d7847ca05d"
                  "078068cc8a792fed69a4e655a6e6d22da134eca2bdeca1e59d3ae7313e45e785"
                  "af89a8f1890bfcc59f03f39c4fb2337c326d94fa04f5548619d6dc",
        .record_end = "79b6f56b6ebf8b8860436eff9d8f03cc73bdf446d30f918af8ff8ba2d078d243"
                      "1ac04657d7871203f15969f160820d7dfca78f65ff954ce5549f2c78aa3a0885"
                      "04527fc561b6ae06020a8772b75ce9336cac35b536a50db26930bfa21e9eb56e"
                      "a20e39cc2bbba66d41c2e8720aa0143d298d8036d7b0090a0214f58c5b1890a7"
                      "5b4783820395e39421f4357a49597eb064123818eace",
    },
    {
        .name = "A.1.2 client application record 0",
        .suite = &kuznyechik_mgm_s,
        .key = ex1_client_write_key_ap,
        .nonce = "310957ef71314433f576cc9b00ad9354",
        .seqnum = 0,
        .header = "1703034011",
        .length = 16385,
        .record = "ea6cb652c7cbe6b50560d0364dc94d902560dfe55d8b83c8aa919f5a1e5492e7"
                  "4ca5156f18bec8eab6971caa2d2c1ff146ea5fef5d62682601868ffcd2688f34"
                  "83899c31f6ba87538682e7f895f653c09bfe95abf3eedf7ebb261ccc593dfcb0"
                  "04f05119567148bb35f3c7b4f09713a6247a047ef29b05f7720e375a6e3264f4"
                  "7922eaebe3aa6d1e80832806d5f20e7c56662a7128b191829597db",
        .record_end = "6a5184907d9ff8d3fc0994a3c850ddbc2d0420eb66ea177fcdd78f16246e2076"
                      "039c525604f79a007f472ac7a20a45741b9d96e38e565899d40a724b8a37ff68"
                      "702bf9a645d04962bbc9c66a35ffd219a08a385fe4cdd0a1f3f080becdf01e45"
                      "68c338fad2c850dfeaa98a7f1b95eca172ba7f7526e3bff2eff2395ce4561867"
                      "dc9de8fd10f38bca1e44b0207af4cce88155836330bc",
    },
    {
        .name = "A.1.2 client application record 1",
        .suite = &kuznyechik_mgm_s,
        .key = ex1_client_write_key_ap,
        .nonce = "310957ef71314433f576cc9b00ad9355",
        .seqnum = 1,
        .header = "1703034011",
        .length = 16385,
        .record = "0d486a03d03a020296ea0ad1d684a9f4ae35824129141d3434cee064fd5e966f"
                  "88d6e8903913417658e46c49b18bb0ccb29b663d3f380a2cf9e5234bcd27f3a4"
                  "e12ebf3a3c69db7661b08fc1685fadde50f68028a6e85ee12729d6f9cad762ff"
                  "a6bab5fc94ac65baa36885daf85c9b27c68f9e97ab85ecfa760cdd22f9a8c0ba"
                  "6097d7960587ca708834516d9588592dd1b8e05210baa640fe6540",
        .record_end = "55a9c5a6557d35b8f1a9804bfa0f27893edc6aa0350e9630aff6c9b06c3ce01d"
                      "5be51e87ebffac58230d074be121f0779d08f8177afffbb36dcefdd0d0696873"
                      "a772b9a1da73c681b0f8359ec1c74b6e0452095c622c4c797f450caa4f26975a"
                      "311f41f31c6a617747298cc052a6376fa46191658fee5bd8d7a998e7f12e8838"
                      "7365baad4ba490114733fc15a58148e6186484821a94",
    },
    {
        .name = "A.1.2 client application record 8",
        .suite = &kuznyechik_mgm_s,
        .key = ex1_client_write_key_ap,
        .nonce = "310957ef71314433f576cc9b00ad935c",
        .seqnum = 8,
        .header = "1703034011",
        .length = 16385,
        .record = "f8b5732a300c8ef05fb712a2972f4db84be783a959090398e989516b6a54f333"
                  "331049283186bd1c42efd98003a476a2408eace0d7047fb536979386c26b5523"
                  "f933a4f5bd7048b094ec5f5627edfa9899de1af8d9a493e481ba5da0857be15a"
                  "3f21ca01e22092159baa770569cfbe54f653befb4a8b32295defe992258f4581"
                  "257e936af549e82d54ea6c09ef0d987bf3a3e8453c1548cef1c349",
        .record_end = "0ef4e88899aa3481aedae0e257449f80a20cbdf070ec02211b6b9cba9248b192"
                      "cf75c88a085dbff77abcfb1d82daa4211b487a48230350cba4f338dd0bfd36d8"
                      "aac5ee709456b7e317c78e7198fb72645b45eefd3f93bf1c021f9e74a2ed2bcc"
                      "1cf5d367b553c7e7e9d80dd2447c7d13d0345fef2976696dfe579e5f71740c71"
                      "3124cfbad66c7bb5bc21aaae2f1e08605c248adaf8ba",
    },
    {
        .name = "A.1.2 client application record 9",
        .suite = &kuznyechik_mgm_s,
        .key = ex1_client_write_key_ap,
        .nonce = "310957ef71314433f576cc9b00ad935d",
        .seqnum = 9,
        .header = "1703034011",
        .length = 16385,
        .record = "c1719b62d4f5e295ab8a4a2cbd6bbef30f07297d96004ebabe315090247510a6"
                  "bee6395676956b4249b16b52ce9fe171b1f4693f48b3446d48a99b6224537fbb"
                  "9bc8bf54aea688d21e39f17840db9f33632ea196922b7e15d6ae080f9f3b33f2"
                  "fabe63bb66e21c590785efaebe75bb1e17c9e5f58a1b1d1101de95f9bf346c62"
                  "1c63cabeb6d7245db75f18da495f129a652ce6b7e0fe47fb210d6a",
        .record_end = "2af9d515b26c3d8f37f9bf5f3a766d8b03189a78605069179fb9cf9b1a449dc0"
                      "4f0fe37e67fdf9a0341b1f0d64aa2871d4dfef10ec7dfe7475cfe364bb4d9453"
                      "a9f176829887148f3e8c0eee858f9c17c0b753c145d13bd2a96b23822f73dc6c"
                      "fd623de3cb70f8d507e436c20e393940f3a36c913c0bcdfe672c903c5522aa41"
                      "0b318dd1268d035c59d3e11ff273b1d7715e2fbf3aca",
    },
    {
        .name = "A.1.2 server application record 10",
        .suite = &kuznyechik_mgm_s,
        .key = ex1_server_write_key_ap,
        .nonce = "2fe91f7118354026317e1ab4d82217b2",
        .seqnum = 10,
        .header = "1703030013",
        .plaintext = "010015",
        .record = "7cbc00ad5d29e301739394d31942c6a16658e9",
    },
    {
        .name = "A.1.2 client application record 10",
        .suite = &kuznyechik_mgm_s,
        .key = ex1_client_write_key_ap,
        .nonce = "310957ef71314433f576cc9b00ad935e",
        .seqnum = 10,
        .header = "1703030013",
        .plaintext = "010015",
        .record = "cb19f306c3641754be4fc95390df06f9cd44aa",
    },
    {
        .name = "A.2.2 server handshake record 0",
        .suite = &magma_mgm_l,
        .key = ex2_server_write_key_hs,
        .nonce = "7c9e2ac66304c25b",
        .seqnum = 0,
        .header = "170303000f",
        .plaintext = "08000002000016",
        .record = "4967a7e1ae7bfb375a0f4b25459117",
    },
    {
        .name = "A.2.2 server handshake record 1",
        .suite = &magma_mgm_l,
        .key = ex2_server_write_key_hs,
        .nonce = "7c9e2ac66304c25a",
        .seqnum = 1,
        .header = "170303002d",
        .plaintext = "1400002096145b6168e01c4cf2995096ee12c86b1f531f960a489de9c3442a24"
                     "33e9aeee16",
        .record = "3bfb2aeadbc349fd89afb8e481f8426bcc6b7f5d975fe05e5b28755c00bf353f"
                  "ca6a48e9f0145993c40ce06f37",
    },
    {
        .name = "A.2.2 client handshake record 0",
        .suite = &magma_mgm_l,
        .key = ex2_client_write_key_hs,
        .nonce = "68943c9fa28856a1",
        .seqnum = 0,
        .header = "170303002d",
        .plaintext = "14000020bb830994be38a98ffca3bfd235cd807e81821e6737ab983143dca97b"
                     "9ee0232516",
        .record = "14254ca6b9ebcc4a951a3d1f1040b0b145446df131946ceecbdb6a8ec534f194"
                  "223281b56532a703c492160e2c",
    },
    {
        .name = "A.2.2 server application record 0",
        .suite = &magma_mgm_l,
        .key = ex2_server_write_key_ap,
        .nonce = "712e2f11cd506eb9",
        .seqnum = 0,
        .header = "1703030409",
        .length = 1025,
        .record = "7caa82039f67326c2d735ee809b57750945f5ce2b0c47b8ef1ecada3d3f1ad9e"
                  "3fba5926fdb2b61197d08b8b1399167b6c249c90c0a3101452fd72078fbfb057"
                  "31e06215019395ddcf44aa763dcb1aca8b3f47d033fba12e7c0fbb4dfbdabd8b"
                  "97e996e8e36231be8015412b90cccfbbe2bc967e597fc2e7b251a9bbebaa245b"
                  "63139387203db90bd1bf5300a5b577bf46793db1aa30fedfd1e6a5",
        .record_end = "e1d55816bfd6bffbf6e6fb23d86117d247441bc211d078199c1f8340be808ba6"
                      "e5be092b9e081e95d4a57672a07970a61fef2f4b12a0f401fa30b813fe7cd1bf"
                      "881485157381b8489ec36296c6ee75380fb1daa1b1473358fd87aa41d5dba089"
                      "f528bd5f3b41b34002d945d7e0c49efa54a4efb0da4049f5f248b3f7d46fec05"
                      "a25bbe0a5120106bc21c1ea25eff3125e079ca0f7ffa56fd89c1a80da0a3",
    },
    {
        .name = "A.2.2 server application record 1",
        .suite = &magma_mgm_l,
        .key = ex2_server_write_key_ap,
        .nonce = "712e2f11cd506eb8",
        .seqnum = 1,
        .header = "1703030409",
        .length = 1025,
        .record = "dc593fc6fafc5191242b632e144504a261aef332970ff8316fa4de507bfb471e"
                  "a83c713ff950791078fd9a3178d0268266e12bc970ffb1ee4a56600df32abf9f"
                  "a318ff45c91cdef42e1c1d450059729b1bb6925f773a1e8f304e7ab143f0fc16"
                  "ef16bc4e0df60d76de43390f9cd257ded256209b1675378fe6822cbb19a53620"
                  "bd5b240282cf4977f1c572ab3b1dd6cf497f2757286b7e49cf80c7",
        .record_end = "ee2e29d3f79640d9ca3c35181b9ce939ca16a862ac460424b6aef6b89d533406"
                      "7724ccf2466a804f09fab3ebe737f99c6498eff2379cad6596c3c352f4426876"
                      "95acbc4fb44b5d069fb66605e47945fe2f11509ff7b5961be8ab43ec2060d822"
                      "a994d97c59c8058c951708029ae0beda8045eca025fe02e6d2efaf13202012e9"
                      "e34358de79e561ccec8f549e70073ee6938f4a1aae97465970d65260604c",
    },
    {
        .name = "A.2.2 server application record 128",
        .suite = &magma_mgm_l,
        .key = ex2_server_write_key_ap,
        .nonce = "712e2f11cd506e39",
        .seqnum = 128,
        .header = "1703030409",
        .length = 1025,
        .record = "56a7e2f32541db0ee1563f8ca79eb1293192e2122ba8a89a6cf05b151d205aec"
                  "eb60321d0f637a98880814bef639fc08a1e8222d95a54e5593f8bb9cf520d3fa"
                  "7d38d960e00665bb736a7aff49d7a7bad092ddb1714655edf1a9a24f4727da7e"
                  "873135f2a0534faf7825ea99401fe1f01e8c4246d2b55cebe768fa205b3f7890"
                  "9827b912c6aa9fdde3cfca47f2d9e2e20fbee9606d0e0105a7c97a",
        .record_end = "a72d5f8e43abc13984593f16dcecbe7b26af73fdc82d7be1f913b846d2612531"
                      "ba0f05ff0c52defc8674af3a1ae27393fc092d45dcd0f71e2b54b60ec618c2a4"
                      "5be72ec19b5fb263c2dc780ff3093fd5d2f75185e437be8bb3e5c26f9e0e71b3"
                      "c5d6cca2e0d2f44bb1acda17b189f21ec97c748502a2155e3adc3ccc1ba14eeb"
                      "7cdaa018253fcb57d53a12f548c5456cdda00385ee1c0826ab58e964007c",
    },
    {
        .name = "A.2.2 server application record 129",
        .suite = &magma_mgm_l,
        .key = ex2_server_write_key_ap,
        .nonce = "712e2f11cd506e38",
        .seqnum = 129,
        .header = "1703030409",
        .length = 1025,
        .record = "ee73c4cae69fd30bc4b3a66ca571cd9f3c7aa2c2ba9f428a82249720f717738f"
                  "8c35ac7745b701f3b0cee993eb2cfdab4468b22297a8286c2572de366ac38b70"
                  "471b26a1ec4f19d68e7eda0a231c3bd198013fa05bac92e774a370eb10c0cbd9"
                  "15bacd0117a885804b9a475b44a6f3e87d7bca40f3f52ef4ab624b6edd3094f9"
                  "86269e409f8bb76ceb4be26d4b1af54c0a14d41c291eb8e181f79a",
        .record_end = "10c401a9423d02804b51ddbfe5925294adee0067193fed8f66cbeed9475873b8"
                      "8a730496487e8e7f45fc05eee9c628afe9236696f41a1505aa7392bf71c7eed3"
                      "78035013ade1ef07de5a0230669e133e0d18b6c977a7fe94f4d22ab29cbaa6b5"
                      "cddbf4b35598c0007f3ba69d3fa2730df51d867e1e47cfde22caeacd4c5afd97"
                      "088aeb92d12ce3c685c4e517730b83394fc8514264e2f15e51ce439ded1d",
    },
    {
        .name = "A.2.2 server application record 130",
        .suite = &magma_mgm_l,
        .key = ex2_server_write_key_ap,
        .nonce = "712e2f11cd506e3b",
        .seqnum = 130,
        .header = "170303000b",
        .plaintext = "010015",
        .record = "447a3fae8f86c135189b10",
    },
    {
        .name = "A.2.2 client application record 0",
        .suite = &magma_mgm_l,
        .key = ex2_client_write_key_ap,
        .nonce = "18fb038dbf7241e6",
        .seqnum = 0,
        .header = "170303000b",
        .plaintext = "010015",
        .record = "464aeead391d97987169f3",
    },
};

/*
 * TLSTREE(K_root, i) for the last record with a key and the first one with the
 * next, at each of the three levels. The values are not from the RFC: they
 * were calculated apart from this code, from the formula and the constants of
 * RFC 9367, 4.1.2. That calculation gives all the keys of its Appendix A (two
 * of them have the label of the other direction there).
 */
static const char key_changes_root[] =
    "00112233445566778899aabbccddeeff0123456789abcdeffedcba9876543210";
static const struct key_change {
    const struct suite *suite;
    const char *seqnum;
    const char *key;
} key_changes[] = {
    /* TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L */
    { &kuznyechik_mgm_l, "0000000000000000",
      "aaf7f50df674cf053c9d26d916fbda50ade99d0266dc9641c95062ec60689139" },
    { &kuznyechik_mgm_l, "0000000000001fff",
      "aaf7f50df674cf053c9d26d916fbda50ade99d0266dc9641c95062ec60689139" },
    { &kuznyechik_mgm_l, "0000000000002000",
      "a89690e92671a21d9e0e29c1cef7ab8cc6e585963a83143f1783a4c1643a6e14" },
    { &kuznyechik_mgm_l, "0000000fffffffff",
      "0e1db3f2fcfd375dd0fad3cb55e0b3fbfb986262c5ea38352826bc8a8dd22d6f" },
    { &kuznyechik_mgm_l, "0000001000000000",
      "3b11618571aaa713a852e6c21906deb6827ad32ce206df0663e736a3d68da526" },
    { &kuznyechik_mgm_l, "07ffffffffffffff",
      "e0d82bb841e2350661aa47d7b78faea26ceffa5433c2750ee4178f5928b09c9d" },
    { &kuznyechik_mgm_l, "0800000000000000",
      "4ec7a52b3d8ae1e6a3ba8331414a8411fb0a0db91d012c322d88ba73d98207f6" },
    /* TLS_GOSTR341112_256_WITH_MAGMA_MGM_L */
    { &magma_mgm_l, "0000000000000000",
      "aaf7f50df674cf053c9d26d916fbda50ade99d0266dc9641c95062ec60689139" },
    { &magma_mgm_l, "000000000000007f",
      "aaf7f50df674cf053c9d26d916fbda50ade99d0266dc9641c95062ec60689139" },
    { &magma_mgm_l, "0000000000000080",
      "2f58adb7295ca9bbacf59bae145d1ad4b1be8a32a2d41e8d3eb68ab169a6c340" },
    { &magma_mgm_l, "000000003fffffff",
      "203d5221b61e16be0f11875ce7830dfc264a7691f3e6ad615b4d73482caf3560" },
    { &magma_mgm_l, "0000000040000000",
      "4093d221e214a555a3c2e4744537eeeb5f6c7b91f40ce915cfdd84abe7d6537e" },
    { &magma_mgm_l, "001fffffffffffff",
      "94f53e8ed16aef2a1b11889fb484321204c6dac230af9f8b8594c928c4f599e4" },
    { &magma_mgm_l, "0020000000000000",
      "c245ffc6b1966fc537c91705f4e20f2d7af89efd9ee17f2273aaa3e7c22c944d" },
    /* TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S */
    { &kuznyechik_mgm_s, "0000000000000000",
      "aaf7f50df674cf053c9d26d916fbda50ade99d0266dc9641c95062ec60689139" },
    { &kuznyechik_mgm_s, "0000000000000007",
      "aaf7f50df674cf053c9d26d916fbda50ade99d0266dc9641c95062ec60689139" },
    { &kuznyechik_mgm_s, "0000000000000008",
      "20d154ffd3d31a894404043ccbe84398722b25bfda428f203318b64b0ceeebe5" },
    { &kuznyechik_mgm_s, "000000000000ffff",
      "502fc8c90b3fe24ff858978b1d0a510b8fa306e6c593826167880f97ad39ee77" },
    { &kuznyechik_mgm_s, "0000000000010000",
      "629de78369ecfb7d260035f9a5f7897cd66adbe8fea38b589c603e048aa27378" },
    { &kuznyechik_mgm_s, "000000001fffffff",
      "f077b572d27d269a5fa17e40aa51f485814dd8d2301444b36d527b87a916572b" },
    { &kuznyechik_mgm_s, "0000000020000000",
      "2e060cb7a6fbf1e944e50f3e387120215d8c651bf9ba2392482d38ca549fe653" },
    /* TLS_GOSTR341112_256_WITH_MAGMA_MGM_S */
    { &magma_mgm_s, "0000000000000000",
      "aaf7f50df674cf053c9d26d916fbda50ade99d0266dc9641c95062ec60689139" },
    { &magma_mgm_s, "0000000000000001",
      "6045083d7d19b7faa34c050cb43940ec6e9fdc7e7489183053d137644a65a829" },
    { &magma_mgm_s, "0000000000001fff",
      "6d3638b862e1abb4fe5629493d4720da999a92c11e938a7eef2f40a334099ba7" },
    { &magma_mgm_s, "0000000000002000",
      "566e8141b0634f7e8815cd656509e6b6391028bc87a0b3008e35bbbc8997656a" },
    { &magma_mgm_s, "0000000003ffffff",
      "e29d4d1e5acebb7fd913c31117be56e4cc0bc346aa220028ca15e565d70d7613" },
    { &magma_mgm_s, "0000000004000000",
      "bd2218350ea647e7e5555aa4e217ebc2d2c469a2be4a9c53c2b6ae0682237f41" },
};

static int hex(unsigned char *buf, size_t max, size_t *len, const char *str)
{
    return OPENSSL_hexstr2buf_ex(buf, max, len, str, '\0') == 1;
}

/* The test runs with the engine or with the provider */
static int provider;

/*
 * Set the constants of TLSTREE, and the number of the record: with the
 * parameters of the provider, which need no patch of OpenSSL, or with the
 * ctrls of the engine
 */
static int set_tlstree(EVP_CIPHER_CTX *ctx, const char *mode,
                       const unsigned char *seqnum)
{
    if (provider) {
        OSSL_PARAM params[2];

        params[1] = OSSL_PARAM_construct_end();
        if (mode != NULL) {
            params[0] = OSSL_PARAM_construct_octet_string("tlstree_mode",
                                                          (void *)mode,
                                                          strlen(mode));
            if (EVP_CIPHER_CTX_set_params(ctx, params) <= 0)
                return 0;
        }
        /* after the mode, as libssl does */
        if (seqnum != NULL) {
            params[0] = OSSL_PARAM_construct_octet_string("tlstree",
                                                          (void *)seqnum, 0);
            if (EVP_CIPHER_CTX_set_params(ctx, params) <= 0)
                return 0;
        }
        return 1;
    }
    return (mode == NULL
            || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_SET_TLSTREE_PARAMS, 0,
                                   (void *)mode) > 0)
        && (seqnum == NULL
            || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_TLSTREE, 0,
                                   (void *)seqnum) > 0);
}

static int set_key(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher,
                   const struct record *r, int enc)
{
    unsigned char key[32], nonce[16], seqnum[8] = { 0 };
    size_t len;

    seqnum[7] = r->seqnum;
    return hex(key, sizeof(key), &len, r->key) && len == sizeof(key)
        && hex(nonce, sizeof(nonce), &len, r->nonce)
        && len == r->suite->nonce_len
        && EVP_CipherInit_ex(ctx, cipher, NULL, NULL, NULL, enc) > 0
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)len, NULL) > 0
        && EVP_CipherInit_ex(ctx, NULL, NULL, key, nonce, enc) > 0
        && set_tlstree(ctx, r->suite->tlstree_mode, seqnum);
}

static int test_record(const EVP_CIPHER *cipher, const struct record *r)
{
    static unsigned char plain[MAX_PLAINTEXT], out[MAX_PLAINTEXT + MAX_TAG];
    static unsigned char dec[MAX_PLAINTEXT + MAX_TAG];
    static unsigned char expected[MAX_PLAINTEXT + MAX_TAG];
    const size_t tag_len = r->suite->tag_len;
    unsigned char header[5], bad;
    size_t len = 0, header_len, head_len, end_len = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl, ret = 0;

    printf("%s: ", r->name);
    if (ctx == NULL)
        goto end;

    memset(plain, 0, sizeof(plain));
    if (r->plaintext == NULL) {
        len = r->length;
        plain[1024] = 0x17;
    } else if (!hex(plain, sizeof(plain), &len, r->plaintext)) {
        goto end;
    }
    if (!hex(header, sizeof(header), &header_len, r->header))
        goto end;

    if (!set_key(ctx, cipher, r, 1)
        || EVP_CipherUpdate(ctx, NULL, &outl, header, (int)header_len) <= 0
        || EVP_CipherUpdate(ctx, out, &outl, plain, (int)len) <= 0
        || outl != (int)len
        || EVP_CipherFinal_ex(ctx, out + len, &outl) <= 0
        || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, (int)tag_len,
                               out + len) <= 0)
        goto end;

    if (!hex(expected, sizeof(expected), &head_len, r->record)
        || head_len > len + tag_len
        || memcmp(out, expected, head_len) != 0)
        goto end;
    if (r->record_end == NULL) {
        if (head_len != len + tag_len)
            goto end;
    } else if (!hex(expected, sizeof(expected), &end_len, r->record_end)
               || end_len > len + tag_len
               || memcmp(out + len + tag_len - end_len, expected,
                         end_len) != 0) {
        goto end;
    }

    /* The published bytes are in "out": decrypt it, then with a wrong tag */
    for (bad = 0; bad <= 1; bad++) {
        out[len] ^= bad;
        if (EVP_CIPHER_CTX_reset(ctx) <= 0
            || !set_key(ctx, cipher, r, 0)
            || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)tag_len,
                                   out + len) <= 0
            || EVP_CipherUpdate(ctx, NULL, &outl, header,
                                (int)header_len) <= 0
            || EVP_CipherUpdate(ctx, dec, &outl, out, (int)len) <= 0
            || outl != (int)len)
            goto end;
        if ((EVP_CipherFinal_ex(ctx, dec + len, &outl) > 0) == bad)
            goto end;
        if (!bad && memcmp(dec, plain, len) != 0)
            goto end;
    }
    ret = 1;

end:
    printf("%s\n", ret ? "passed" : "FAILED");
    if (ret)
        ERR_clear_error();
    else
        ERR_print_errors_fp(stdout);
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

static int seal(EVP_CIPHER_CTX *ctx, size_t tag_len, unsigned char *out)
{
    static const unsigned char header[5] = { 0x17, 0x03, 0x03, 0x00, 0x40 };
    static const unsigned char plain[48] = { 0 };
    int outl;

    return EVP_CipherUpdate(ctx, NULL, &outl, header, sizeof(header)) > 0
        && EVP_CipherUpdate(ctx, out, &outl, plain, sizeof(plain)) > 0
        && outl == sizeof(plain)
        && EVP_CipherFinal_ex(ctx, out + sizeof(plain), &outl) > 0
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, (int)tag_len,
                               out + sizeof(plain)) > 0;
}

/*
 * A record with TLSTREE must be the same as with the expected key without it.
 * The context is one for all the records of a suite, as in a connection.
 */
static int test_key_changes(const EVP_CIPHER *cipher, const struct suite *suite)
{
    static const unsigned char nonce[16] = { 1, 2, 3 };
    EVP_CIPHER_CTX *tree = EVP_CIPHER_CTX_new(), *ctx = EVP_CIPHER_CTX_new();
    unsigned char root[32], key[32], seqnum[8], out[64], expected[64];
    const size_t n = sizeof(key_changes) / sizeof(key_changes[0]);
    const struct key_change *first = NULL, *k;
    size_t i, len, count = 0;
    int ret = 0;

    printf("Key changes, %s, %s: ", suite->cipher, suite->tlstree_mode);
    if (tree == NULL || ctx == NULL
        || !hex(root, sizeof(root), &len, key_changes_root)
        || EVP_CipherInit_ex(tree, cipher, NULL, NULL, NULL, 1) <= 0
        || EVP_CIPHER_CTX_ctrl(tree, EVP_CTRL_AEAD_SET_IVLEN,
                               (int)suite->nonce_len, NULL) <= 0
        || EVP_CipherInit_ex(tree, NULL, NULL, root, nonce, 1) <= 0
        || !set_tlstree(tree, suite->tlstree_mode, NULL))
        goto end;

    /* In the end return to the first record */
    for (i = 0; i <= n; i++) {
        k = i < n ? &key_changes[i] : first;
        if (k == NULL || k->suite != suite)
            continue;
        if (first == NULL)
            first = k;
        memset(out, 0, sizeof(out));
        memset(expected, 0, sizeof(expected));
        if (!hex(seqnum, sizeof(seqnum), &len, k->seqnum)
            || !hex(key, sizeof(key), &len, k->key)
            || EVP_CipherInit_ex(tree, NULL, NULL, NULL, nonce, 1) <= 0
            || !set_tlstree(tree, NULL, seqnum)
            || !seal(tree, suite->tag_len, out)
            || EVP_CIPHER_CTX_reset(ctx) <= 0
            || EVP_CipherInit_ex(ctx, cipher, NULL, NULL, NULL, 1) <= 0
            || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                                   (int)suite->nonce_len, NULL) <= 0
            || EVP_CipherInit_ex(ctx, NULL, NULL, key, nonce, 1) <= 0
            || !seal(ctx, suite->tag_len, expected)
            || memcmp(out, expected, sizeof(out)) != 0) {
            printf("record %s: ", k->seqnum);
            goto end;
        }
        count++;
    }
    ret = count > 1;

end:
    printf("%s\n", ret ? "passed" : "FAILED");
    if (ret)
        ERR_clear_error();
    else
        ERR_print_errors_fp(stdout);
    EVP_CIPHER_CTX_free(tree);
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

int main(void)
{
    static const struct suite *const suites[] = {
        &kuznyechik_mgm_l, &magma_mgm_l, &kuznyechik_mgm_s, &magma_mgm_s
    };
    size_t i;
    int failed = 0;

    OPENSSL_add_all_algorithms_conf();
    provider = OSSL_PROVIDER_available(NULL, "gostprov");

    for (i = 0; i < sizeof(records) / sizeof(records[0]); i++) {
        const char *name = records[i].suite->cipher;
        const EVP_CIPHER *cipher = EVP_get_cipherbyname(name);
        EVP_CIPHER *fetched = EVP_CIPHER_fetch(NULL, name, NULL);

        if (cipher == NULL)
            cipher = fetched;
        if (cipher == NULL) {
            printf("failed to load %s\n", name);
            return 1;
        }
        if (!test_record(cipher, &records[i]))
            failed++;
        EVP_CIPHER_free(fetched);
    }

    for (i = 0; i < sizeof(suites) / sizeof(suites[0]); i++) {
        const EVP_CIPHER *cipher = EVP_get_cipherbyname(suites[i]->cipher);
        EVP_CIPHER *fetched = EVP_CIPHER_fetch(NULL, suites[i]->cipher, NULL);

        if (!test_key_changes(cipher != NULL ? cipher : fetched, suites[i]))
            failed++;
        EVP_CIPHER_free(fetched);
    }

    printf("%s\n", failed ? "Some tests FAILED!" : "All tests passed!");
    return failed != 0;
}
