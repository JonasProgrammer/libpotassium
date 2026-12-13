// SPDX-FileCopyrightText: 2026 libpotassium team
// SPDX-License-Identifier: BSL-1.0

export module potassium.tests.noise_vectors;

import potassium.core;
import std;

using namespace potassium::literals;

// Values selected from Cacophony's public-domain test vectors.
// https://github.com/haskell-cryptography/cacophony/blob/8ee9d41e34a1a596cfa3ab12aa4069ff87dc1247/vectors/cacophony.txt

export namespace noise_vectors
{
inline constexpr auto initiator_ephemeral_key = "893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a"_hex_bytes;
inline constexpr auto responder_ephemeral_key = "bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b"_hex_bytes;
inline constexpr auto initiator_static_key = "e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1"_hex_bytes;
inline constexpr auto responder_static_key = "4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893"_hex_bytes;
inline constexpr std::string_view prologue = "4a6f686e2047616c74";

inline constexpr std::array<std::string_view, 6> payloads{
        "4c756477696720766f6e204d69736573",
        "4d757272617920526f746862617264",
        "462e20412e20486179656b",
        "4361726c204d656e676572",
        "4a65616e2d426170746973746520536179",
        "457567656e2042f6686d20766f6e2042617765726b",
};

struct test_vector
{
    std::string_view name;
    std::string_view handshake_hash;
    std::array<std::string_view, payloads.size()> ciphertext;
};

inline constexpr std::array<test_vector, 16> vectors{{
        {
                "Noise_N_25519_ChaChaPoly_SHA256",
                "6497ab83a10e5d03b42e6f770738f62f91584b0b589380fddff642b141af56b6",
                {
                        "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c794430db5925e72ccdb0333fb13bd1f920cc34627b8fe30f81383a15d67a9ba306ca",
                        "b9546f9f6bc43ff1ab776874425ddd59a45f6294633df65c8e55ee14cbc175",
                        "4732bd7c598a84a15a477ce67562f54bc4fac4ef04ea178c5796c9",
                        "2fbd9d4fd39df3bbfc22b63525ba454cdd65d1cf9b3ae658612f5f",
                        "81619224c9c0d7ec75eb670b7d3154b8f97bfbd07cf0fe3df2f538b7d19dc5f21e",
                        "8c21c98a5236dad958a67c39829d1bfcfcb0d529af864b17902185f56f3cb7bd86998ddc29",
                },
        },
        {
                "Noise_K_25519_ChaChaPoly_SHA256",
                "915e6abc619b45fbdda6e1a72b2b99d586f0457a0cc370823ff2af2cfa8c0ce7",
                {
                        "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c794418467a8f8358c37e189cac4aa41dadaa6573febe24d52f366661eaa09018ab2c",
                        "e1a9bb158e6b0ac7e1d0907b52cbba5deffc834f315bb46d259b892191a9ab",
                        "307c62740fe0ea34cd04c82d485c080d9fe626cc4be50d6891c55d",
                        "0096d1705d8e078cd2f6d27a4411defbf99e6eef6d1de7992a35c4",
                        "fa0a021154663c491da9af10b88cad02008f06163f3abfe409b2f7b3171f084b93",
                        "f689e1baf168dfbe6f7a61418c78062b4a657323b5104f62f53375adaae067edaa9e9ac0f2",
                },
        },
        {
                "Noise_X_25519_ChaChaPoly_SHA256",
                "e6adfaa886b76b16b2aa79c54434c77fed488c8aa66d2c545608f4352f70f664",
                {
                        "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79446c15957a594079a5bdeae05d01e089fbb7cc6ea2ecfd209b941f73c9235213bc875f7283e9e17ebdac8112627915b455fdc3aaa6de60cb"
                        "3c98302f370fdb03ea850b9b0cf22fec13e4dc0707245c8721",
                        "9868def631af6242aaf00c35218275832d8d022af1c67b9fc5e8ba90f4d91b",
                        "9fdd2576d757f880de49b32b80abf53afec16ddc86769f0e92daff",
                        "0e5a48d10dfd648145b78012bc9edc8440cbb6e9e237eb8d5b9c25",
                        "11a3818b2523d06a64168b814ff680e60930e7145378cd813055f00e1725b5f9e8",
                        "184a48a82f921ee36371d880e2abd177f8967349e992958c66fa51bff262a37845a200d26a",
                },
        },
        {
                "Noise_NN_25519_ChaChaPoly_SHA256",
                "9223fec1b892ec9d0dc2fb3bbeb261f170d1ea679f9c44ccf34aa131b4f5d97e",
                {
                        "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79444c756477696720766f6e204d69736573",
                        "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843a0ff96bdf86b579ef7dbf94e812a7470b903c20a85a87e3a1fe863264ae547",
                        "eb1a3e3d80c1792b1bb9cb0e1382f8d8322bfb1ca7c4c8517bb686",
                        "c781b198d2a974eb1da2c7d518c000cf6396de87ca540963c03713",
                        "c77048eb6919fdfe8fe45842bfc5b8d1ff50d1e20c717453ccdfe6176d805b996d",
                        "61834d7069dcfb7a1adf8d5ac910f83fa04c73a67789895c6f5f995c5db2ce88e49b124178",
                },
        },
        {
                "Noise_NK_25519_ChaChaPoly_SHA256",
                "2efa38a9c7c93ac98f3a097af25c2f58b9e7673787717bc27e98827118c2c1a5",
                {
                        "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79448134d00711fdb390a0d178fa008f6d47d2891e5ea18ae136c3b4c23ac384efb0",
                        "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f1448088438ea16e3701bc0d77744f117bee22451c9afa7f4cdbbcff00c04a8ee0913c88",
                        "a62de29ce27cb80245d440d986ed816c156e9d757d7008df2198b0",
                        "174a35f11c689f4530d7208618e0564ae12f2f50ba8eb4df5382ff",
                        "337e475ebb8eae60f91974c4e455a5af38d1d8628d1803b160d60442874b0a1777",
                        "047e80e060b7bb08b53c5a23dfe9920cae135b9d1dc6302fc475003062723700366346ac9d",
                },
        },
        {
                "Noise_NX_25519_ChaChaPoly_SHA256",
                "6959d38aed4b70824a50c722b47c07e00e88eb3eb14f351c11cbee4f56dac33b",
                {
                        "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79444c756477696720766f6e204d69736573",
                        "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f1448088430da8899553a0e2d18bb3bcdf632634e25dd60e400ecc50c371de2cd83257c7636c5913e463b6bd3f3efe3eb1c9e92f10dde5d45c312e42"
                        "ff98cfadd9f9e92b01ec7604e5d2150eef5db0aed53ab203",
                        "deefd230bea16077f1ceecaad5e4284c3bf2c564e20f694a61b9d4",
                        "6bfa60de93cf432f460dcc86cf66716c22ffb502125832433808c0",
                        "9c9608d8fc3ef689ae393775e8bb60c16f28ab12ff5c94015961e54addb3d64983",
                        "2490983755cc8a904f08a5876acb67db6821de003421b2f72f9f2389b21105ed4d43c4c799",
                },
        },
        {
                "Noise_KN_25519_ChaChaPoly_SHA256",
                "ad54d8295f1c0edeb777a54cc3f11c8d47a52a768e95ec07fdec2157186d8a6f",
                {
                        "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79444c756477696720766f6e204d69736573",
                        "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843f8278c9bfd4ac8797dab12ad727f3584ee2fd7ac7f91598f796ab610fc108e",
                        "f60f01231c3f26f501ad5e48ea49f4bb0a2fa8068ed2da64e28144",
                        "404ffbacac392332d78ef2f984d2790cb3368570f4811664dcf873",
                        "4a00f8718baa702633899a4acd2abe7d4346ba2f44cfccf47f17055273a9ffa905",
                        "f9522ead1a98211435587cdbf28d6bd06b74c46449ff671c969a4e9395a726845666e44ae4",
                },
        },
        {
                "Noise_KK_25519_ChaChaPoly_SHA256",
                "24c6b51ecb76277140ca018b5985bc9f03de321dae2d34dcae433dafef0131d9",
                {
                        "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79440177015efc1fe7a37c629af7120a96274e6ab7afcc9261901d0e09ae32a5bb96",
                        "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843b274d3429adc47ca093ba63ef90f8da89fda108db471dccfa4894aa7b00003",
                        "966b05bc69ec01b8454d3160a214e6f24a3d884eb31ec2408af63f",
                        "0ad887fba4f611bbb4afe44ba3556b8164332ca7d5934634d63d80",
                        "012b28ae646ae7830e2c5472cb023eab071c1db3d8413ec69b513b83832f974c2d",
                        "bb3e6a48160d9c5971d37f975727294e0d868342db31832e54d07191ab0ca3c3703b5ed3d9",
                },
        },
        {
                "Noise_KX_25519_ChaChaPoly_SHA256",
                "c19eadd0f8d8522be26697831dc1aa24832dd6ed448bbd5c838e5085507f0fe1",
                {
                        "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79444c756477696720766f6e204d69736573",
                        "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843f400fce4ce95902ef59044faa56f82999d54d154f9c8cce389d8ba9750a34744cc111762c06149c801e4d7103555f751ed24e5a9bee462"
                        "de92d599511f972c7d19693f003517f6516d2df9151f8ed8",
                        "0c2c3a1b073d149dc3473e01b1f2c786a8d40abdbad68c6abd6759",
                        "e7687d04f3067951944a64c95a4ea276d579ff20a79ed62b99ab72",
                        "e723068d557e26737d15254952940c36186d7d355d0d645147ddb7bfca9a651946",
                        "87bc5857e9d4df2786108193ddcf00b6776c64551ce7119a795e5dd3229edf32bee28d45fa",
                },
        },
        {
                "Noise_XN_25519_ChaChaPoly_SHA256",
                "3e9a5237b8680385267a50da8ecaa453d59509e21cc4f392988514d182a63691",
                {
                        "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79444c756477696720766f6e204d69736573",
                        "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843cede969108db1d801a3c5550fcd4a68b48f7e29e56d7806723fcb465f91e89",
                        "f8332c0aa6726115565aea0afc6d28890e24fadd512e60c9d8ea2c22e87f276f56a236002bbb58d0a1ead5ad40c262ab2bd138391cef42ef97b500cd5c745cce1e25f2420809dead4e6f28",
                        "05173034244d88ec53f37457e682743786d461c1f40ebeba92503f",
                        "e3f9c0732abc45f4c544246545d68248db15f3810a155901076e16ca135dadffdf",
                        "f5ee4ab80ee7539f4c4b168c70ca31f1113f53e38cddc59ed93d4c2152e682afd177f39a91",
                },
        },
        {
                "Noise_XK_25519_ChaChaPoly_SHA256",
                "cefffc5d1074126cc980ebfe902587ff36ba61dc77d4447ebe0f96dc22ae59d7",
                {
                        "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c7944a3785af283c991bab613473804356ef6931f83acf64f99c274b93570857cfc5e",
                        "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f1448088433a4534805fa9fe4eb8343ace6609160c767ad9b832e8eea1d9b7a2111818dd",
                        "5d8e67b9c1b8e36f5dc674bc5cd2ce243fb5d1710fa57de0370da7cc979015398eaad94603b05498ba9a613d2fd923dcaa6fd4288dfd8d70f419bf737efb4cd37f5da37ebb728849318c82",
                        "3205e1265f809505e6edc092839d3156745d2abafbfd946b261e41",
                        "470bcb1ae099555ff0d729500df550418d6ee5149d9e40bd2f4c6b3d263cc818d5",
                        "d7187ed9d217ba6e91cf596e4871012ccedf7b5bed0d4cb8f7affb020fa17a95a23371e0f6",
                },
        },
        {
                "Noise_XX_25519_ChaChaPoly_SHA256",
                "c8e5f64e846193be2a834104c2a009868d6c9f3bd3c186299888b488b2f1f58e",
                {
                        "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79444c756477696720766f6e204d69736573",
                        "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f14480884381cbad1f276e038c48378ffce2b65285e08d6b68aaa3629a5a8639392490e5b9bd5269c2f1e4f488ed8831161f19b7815528f8982ffe09"
                        "be9b5c412f8a0db50f8814c7194e83f23dbd8d162c9326ad",
                        "c7195ffacac1307ff99046f219750fc47693e23c3cb08b89c2af808b444850a80ae475b9df0f169ae80a89be0865b57f58c9fea0d4ec82a286427402f113e4b6ae769a1d95941d49b25030",
                        "96763ed773f8e47bb3712f0e29b3060ffc956ffc146cee53d5e1df",
                        "3e40f15f6f3a46ae446b253bf8b1d9ffb6ed9b174d272328ff91a7e2e5c79c07f5",
                        "eb3f3515110702e047a6c9da4478b6ead94873c11c0f2d710ddb3f09fce024b3a58502ae3f",
                },
        },
        {
                "Noise_IN_25519_ChaChaPoly_SHA256",
                "158e0eacd5ea04ec3802b531dc7ad64f55ef7fa8fad6300eb6d21b70fcc65fef",
                {
                        "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79446bc3822a2aa7f4e6981d6538692b3cdf3e6df9eea6ed269eb41d93c22757b75a4c756477696720766f6e204d69736573",
                        "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f1448088431855403951330e472780b89acb829315a31a8ef71156cec601ef4e41fd61c8",
                        "018b1a5b9d8448320c2c9557ea66909d73e45c1906b5d887225aa7",
                        "0aa0f7c92f13b56ff02a3a9d128fe01b8a58843a9167da13e3fe27",
                        "f3c3e5cc49fcdc79f84f0302de823f75712407c4a418f472727c3da75e14561c9a",
                        "02420a92672a3f7f4bc4e4b1ed94cf498ac503dcf5a764704801eb0b993bc3b2cda94b7e74",
                },
        },
        {
                "Noise_IK_25519_ChaChaPoly_SHA256",
                "0b0f68fb0c27e03ce9b97565995ed4838cc0581b762ef72b062f6a546419fad7",
                {
                        "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c7944718da798efbcd91528520204f904b9bd6c7413dccdc214d951e15253e39987f18146e8cd0873654207148333479d4d16c289f0294b2996"
                        "0a72f48e0b7bba2e89083169825e59642148d492020664ccf7",
                        "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f1448088435361e70b2ed446e6c9ec387d1d6b3b840f194e373979d241b203c4acafccf5",
                        "050e9f3c8fac16b68dbce8f8c4bfbf6617c897f9ada4aa29aa19c8",
                        "344233a6cabb7141d80f3da2fedc311d9646bbb0f505afe403a667",
                        "62cdeeb172ad7ade7aa7d9e069da5790f12331bfa00177787a1d0810c67dc3b2b4",
                        "029bead1b40992327044d409d9a1f3ad8f36c3c452775d557e18bbeb2e8dfcead32d514024",
                },
        },
        {
                "Noise_IX_25519_ChaChaPoly_SHA256",
                "c95696b7e335ad2ef3b5a35cb407b40c6376ee4f39c4619ffa37929b6dd8026d",
                {
                        "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79446bc3822a2aa7f4e6981d6538692b3cdf3e6df9eea6ed269eb41d93c22757b75a4c756477696720766f6e204d69736573",
                        "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843db451ba0cc81ba55f01e5aeb04e3748f337344ed2a494219a3fae8ef756f95054f06f10bbe3e8a27bdf263fc314e16c300bf822646c34d"
                        "35641d9635ea993c4694966ab721281c5093bc5d3831bf0a",
                        "90a3ae2a6f1c0f3c2b7a81c5ddfb3a068376a18b9267745459497b",
                        "a54a54e469da6914ec8edeb1f2c1fc7434ab6a4834a0736b34fd9e",
                        "8c4238fcd84fb9bb2be8cd2e3de1bb0098ad04b67c5b2f51275db91aa3641eca38",
                        "39a819a8befe3e151ccb045ad6adb3590f3326936e8402e1e896435b3d543fe4cd423af3b7",
                },
        },
        {
                "Noise_XX_25519_ChaChaPoly_SHA512",
                "b98d52b12437f34cfec8312fe038c869b5c4882dfe45fb064e746d88783e56a3773ee191e726776467ec3b309f0093f7e712a87062c625e6c8d766bb172cea42",
                {
                        "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79444c756477696720766f6e204d69736573",
                        "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843d7c6169611117c6e843085d5ec1af406d58f75d17052f76fc87b7e624027b002be220520a7766451ec44fa8388d120354c0f8c8b8a83eb"
                        "281d131cd231a5f3cc6a809c5dffb06cb8d792415336b4c0",
                        "438696ce0ba3e21424cad39c48b89839fc102c64e3f3e81b6431c0c915d7983d0d7d87e611485ef5bf005c25a052289c949d3e1dd51b536bfda2eb3d14988f9c3291a1ac64b7b4cba0a019",
                        "56430f48030039cfd44539edb61a3b87e1cd461a765cb539c3f4b6",
                        "0709391497714d94a8f62959fe15153996001daadbc1dec326a03ba8ff416b47f5",
                        "3d5f431ceee58c3ff1bdcdf874aaca9f564b743286a995ed03dffa8b65f33ac45c8c4b196d",
                },
        },
}};
}  // namespace noise_vectors
