// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying file COPYING.
#include <net.h>
#include <netbase.h>
#include <chainparams.h>
#include <crypto/mlkem.h>
#include <util/strencodings.h>
#include <algorithm>
#include <test/util/logging.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>
#include <boost/test/unit_test.hpp>
#include <array>
#include <span>
#include <memory>

struct V2TransportTestAccess {
    using RecvState = V2Transport::RecvState;
    static void SetKemSuite(V2Transport& transport, uint8_t suite)
    {
        transport.m_kem_suite = suite;
    }
    static BIP324Cipher& Cipher(V2Transport& transport)
    {
        return transport.m_cipher;
    }
    static V2Transport::RecvState ReceiveState(V2Transport& transport)
    {
        LOCK(transport.m_recv_mutex);
        return transport.m_recv_state;
    }
    static uint8_t KemSuite(const V2Transport& transport)
    {
        return transport.m_kem_suite;
    }
    static std::vector<uint8_t> RecvBuffer(const V2Transport& transport)
    {
        LOCK(transport.m_recv_mutex);
        return transport.m_recv_buffer;
    }
    static bool SecretCleared(const V2Transport& transport)
    {
        return std::ranges::all_of(transport.m_mlkem_shared, [](unsigned char byte) { return byte == 0; });
    }
    static bool DkCleared(const V2Transport& transport)
    {
        return std::ranges::all_of(transport.m_mlkem_secret, [](unsigned char byte) { return byte == 0; });
    }
    static std::array<size_t, 2> DirtySecrets(V2Transport& transport)
    {
        transport.m_mlkem_shared.fill(0x42);
        transport.m_mlkem_test_m.fill(0x42);
        const auto* base = reinterpret_cast<const std::byte*>(&transport);
        return {size_t(reinterpret_cast<const std::byte*>(transport.m_mlkem_shared.data()) - base),
                size_t(reinterpret_cast<const std::byte*>(transport.m_mlkem_test_m.data()) - base)};
    }
};

namespace {
struct MnhV2Setup : BasicTestingSetup {
    MnhV2Setup() : BasicTestingSetup(ChainType::MNHREGTEST) {}
};
}
namespace {
/** d || z || m for keyGen tcId 51 of mlkem1024_acvp.json; m = 01 * 32 is the encapsulation randomness used below. */
std::vector<uint8_t> AcvpSeed()
{
    auto seed = ParseHex("F3A706FAF090C03DB506863AB0B20BD8A1627956318E88C67EB875E8E7266009"
                         "35D2BC43DD1CC879F765BF2A0C5E297889DDE910E57E2BB0EAE417B90AB7A275");
    seed.resize(96, 1);
    return seed;
}

/** An initiator (Menhir chain) seeded with AcvpSeed(); it has already sent its key. */
std::unique_ptr<V2Transport> MakeInitiator()
{
    CKey unused;
    std::array<std::byte, 32> entropy{};
    return std::make_unique<V2Transport>(0, true, unused, entropy, std::vector<uint8_t>{}, AcvpSeed());
}

/** The responder's reply (ct || garbage terminator || version packet) to the initiator key of MakeInitiator(). */
std::vector<uint8_t> ReplyToKey()
{
    auto initiator = MakeInitiator();
    CKey unused;
    std::array<std::byte, 32> entropy{};
    V2Transport responder{1, false, unused, entropy, {}, AcvpSeed()};
    const auto& [key, more, type] = initiator->GetBytesToSend(false);
    std::vector<uint8_t> key_copy(key.begin(), key.end());
    initiator->MarkBytesSent(key.size());
    std::span<const uint8_t> key_input{key_copy};
    BOOST_REQUIRE(responder.ReceivedBytes(key_input));
    const auto& [reply, more2, type2] = responder.GetBytesToSend(false);
    return {reply.begin(), reply.end()};
}
} // namespace

struct BIP324CipherTestAccess
{
    static bool KeyValid(const BIP324Cipher& cipher)
    {
        return cipher.m_key.IsValid();
    }
    static auto RecvGarbageTerminator(const BIP324Cipher& cipher)
    {
        return cipher.m_recv_garbage_terminator;
    }
};

BOOST_FIXTURE_TEST_SUITE(mnh_v2transport_tests, MnhV2Setup)
BOOST_AUTO_TEST_CASE(key_exchange_sizes_and_validation)
{
    std::array<unsigned char, 32> secret{};
    secret[31] = 1;
    CKey fixed_key;
    fixed_key.Set(secret.begin(), secret.end(), true);
    std::array<std::byte, 32> entropy{};
    V2Transport initiator{0, true, fixed_key, entropy, {}};
    const auto& [key, more, type] = initiator.GetBytesToSend(false);
    BOOST_CHECK_EQUAL(key.size(), 1U + 1568U); // KEM suite id, then the key
    V2Transport responder{1, false};
    std::array<uint8_t, 1U + 1568U> invalid{};
    invalid[0] = KEM_SUITE_MLKEM1024;
    invalid[1] = 0x01;
    invalid[3] = 0xd0; // high bits of the second coefficient
    invalid[2] = 0x10; // second coefficient 3329 (key bytes 1-2, after the suite id)
    std::span<const uint8_t> data{invalid};
    BOOST_CHECK(!responder.ReceivedBytes(data));
    const auto& [reply, more_reply, reply_type] = responder.GetBytesToSend(false);
    BOOST_CHECK(reply.empty());
}

BOOST_AUTO_TEST_CASE(acvp_and_packet_vector)
{
    // keyGen tcId 51 of mlkem1024_acvp.json (d, z, ek, dk). Encaps uses m = 01 * 32: ct and K are not ACVP values here;
    // the generator checked K by OpenSSL 4.1 decapsulation of ct, and mnh_v2_vector.py derives the session values from K.
    const auto d = ParseHex("F3A706FAF090C03DB506863AB0B20BD8A1627956318E88C67EB875E8E7266009");
    const auto z = ParseHex("35D2BC43DD1CC879F765BF2A0C5E297889DDE910E57E2BB0EAE417B90AB7A275");
    const auto expected_ek = ParseHex(
        "8D0923CA8A2DA2B4146EC25321122B8A5AA8AFE0C03415273008A46EE83031E98AAAA125ABC75D3B30322560C197E75D"
        "D0E48A348099F7B2144D7B8A8660A4A97BCF19C0583BD9BB2123033CD7BB5A14B08B817831A673A28170F5F6443C0551"
        "913A327CBA18C3A053C4040250403B70AB9588832403AA0FC37665E04980FE1602E7D2715D9CBC00515DF432A4F5B32B"
        "3BC92AE3F31700166D498123E94576509B712B18491B1435EE7AB7AEB1AD30D72348C3CC083ABE24A8B12097BF32F792"
        "476288EECC3BF630ADCDAC6ACA7950D9839501A448500742BAE37F109203A809B2B960A307E25347A32C3EAB79288173"
        "A878789B296E9E8C1C28C5BB3AC472601C9765F7B77225A810C7B85370BEF4A5B079D2015ADA54236B8F33840675F9B2"
        "EB427A1B5974CD5C61B24010886C5A7BDA5BBED974AF7217F3338AD719CB308A8BCB1B6D6ED2A1643736C29095E8A845"
        "2A3A36C7BB5AE58CBFDC61529466A90F454ED6895B0861083DD1371999B2F559A3A487CF59A074FB49215EA6A6BE656F"
        "9AF17B121A2447CB7985590E9738842B899BA57AC311810AE2D9794F37483DD6BCCB64AF6D56588AE94665961C025C3A"
        "A2861974C236BCA4BD8FF5509F7AB774593E7C5549E57C2F18D15C0515094AD9A0DFAA0601E524F8231156B627BB25A0"
        "DAE04DACD0A66C041CEF400583FC13BAE640291A39A5C5CA8BCA1AD5C683CDD8290891A76940817DD8C9F52678780548"
        "E37A05806600801426DBB950C3B2BA34E24CC77864DD91B39F1408C716A69DF63342854E50A245FB50977B9410DED2C9"
        "3F86B1F9D5A78B87BF81E51CA620A7E8566B19AB700964A40E3266415228D432156E5CBDF52364A90483A55C39B3FB16"
        "FC7465A3F8AC801B70B9FB28B583444BA5C1A73722D417A9D6D9B7DEB08BC6B330FF27CF61AB8831E27758C64AF3B121"
        "50CB7B33ABC29858106D63686D8762459ABF9413850AE53ED6313F76F83D0FB8AB34374E7DF693E4A1B3E5A8AD0CE820"
        "AFE1CF401ACDE650A8101B0946022D52178E19613C42B88B07CC04EAA81DFB28AC9DC076236B67219A30F8F945DD57BD"
        "2F335C52D59372308D38993467DB53DA3382B74867B616481BD0091A2232C1116DC88A589DB9107224A681008C67C589"
        "186A6929549BEEF92253DB02B0C8AA9F9C875A670266C72BCBDB4F5625043703C1A0457395832E4C335180462ED2220C"
        "59E7361903C107D85457F6CD82EB820D0855D97675C2E0151CDB73C2885DDB7849D74541580124E890116A65BC068093"
        "B57914E20C937C60A3EB25576F1A976A9583839B672144CD4A45C3477A45C29B4E0BC2BDBD206585C9B7A7741C8B6B57"
        "93A92797A15AE7A5B73A74B2971463634BA52AA792AF05530730B6D0A89A346156B733677932BD36593A7496130CC458"
        "DCC5CA987C21960604EC8A8C5396056680CBF3F1AAC4F401AA5029FB2150434BB4706C31A2D54E4297939FA7C9C6F857"
        "00613CEB65C7F03AC56EB86E2D27CCC6DCB7B9394DCDB942FF222D86958A996C0CB6A8A44F97A70441C95FA71250116E"
        "EC20863C0B5A643458788AB001F8869D909922F51EE547A1E889255B3A0599C65842E5AB8D73872F053BC62392EA5389"
        "6D328102D460BF1609583C22C3B43780EC6DAD0319EB4A5A65B4756C3CB40EAA935183BF8BD46ABE76BA46E199103A53"
        "13C3235F49C915E097BCA804DE680781D8365731BEAC6789A9203FB8787C4C070E00A13A6722A66A28236DB179825653"
        "D33CCF898B72C6B8450D97AFD3276BB13340519CBEDA708D12A858F54C49F4547195B7788A9150B2649E36AA39412192"
        "6D568A488B16D3557B2A32AF57D11FC3373F80A28C0723273D362502E7C428AB44D3CBABF9EA585FD1BD0C9846556A1E"
        "196B78CF951592984A0A8487A78C2317D7ACA4118E1049750A0788F0D66AD9E48E34731130ABA0B427360A856D96D80B"
        "3F028FDD3ABA9035C10106BA1C0934BED36C6D7C7434249654EA89FC22137F4AB903653B75FB25B6F01635E6CC7D39CF"
        "1508690562826B49B6FFC59E0DD35022E541F8BA0D304AA5B4E20606907C424395666C54ABC2B8FB009847C863176850"
        "00C231215C8C15945860F6A85DDB98A8C3A527F2749D3C027E694E8F0B0F0FA454913AADB635AADD452F7128BF775256"
        "9669A8B93290EB92E78F6ADFF23E89F57F3890753B51F12F3F3A8A654E677847");
    const auto expected_dk = ParseHex(
        "6CBBB491D7B3A3439F53C9027BD727A0E1C78004B4CDB66760E50F1BF97FFF0139F82862F1F3178A077B6AF77735CB80"
        "2E91316BC207B9F1485FF7A868891E003BB9C6558BE6052C0826AF1CB5836B94C7D5D714EEFC7CFD983E9884B7134849"
        "9DCA05DEF33B49D1C14BBBB95AB195BD72219B18BD0C704275CC94AB06653BBB9E0EEC74181903A0081AAE068B81EBAE"
        "8925335B8134B1480A60F758282C2F011B909641266774513A19090BC672EB3A0708CB577F134151C155C1E560D9B335"
        "A35A4D75F223502752CD250C9A7778EFC76A52709813A24679B987A6172F1714641EA6902D364F96357E92B44275EBCC"
        "E7F6207BB0A215E98B3AA92DAA46A39AD9132F3874C6239391E716BA600E42BC7084425051F865756A89DAB46A76104E"
        "183A12031B99BE86257B583C2E88104FEC3BFCAA50F238BEEC20ABF31219685885F2C3CE2F80C09B874E73A8712D35B8"
        "EE819D84B1C59A37947C0B9E25F066EE030ED28172FD5914B562408BA9B9DE9BAB2B95A4F30C22ECE458E133371A693D"
        "9458058265A75AD6CA5707617B38A1B6F396FB199CC1C77100741DE37500F1BBB10B9204EEB7C3F5B91A1CC91B6D4072"
        "AF410957358ACB0625488B9F6A9915758B7CC9B4AFE7D5AD6A95231A7A711B3A8996E23AFB3695B45B6D919C771D7685"
        "D90A7550A9B5B1E7538A365451A5A815009E49326C6541CAF0BA685056BF82EA4AB504161B555568583802800554A948"
        "0602437B0B9677FAC638A2508154A658E0623C62666E078D21A5A545A818D66C9547B9749458B735A4AD51812950E8A6"
        "25A1B2A753ABBBA16415006300AD32D34C8B0B3B2AF4D1CFBDE08B4F06C70DE4BA28FB3763745CCE133DD2E488F89A51"
        "E7A586A86AC928867B0541438AF5645DE3211AA94ACA4A1095896EBC363C374A85565C1EBA030B5EA21B9B8A140E131E"
        "D07580D5B8590446988DA65939A823A84661B26CA12461AFE373519F43C13987A96A9069CD6B9177B205B25B5197DBCD"
        "E66C6457892C1DF96FE50AB7EF3B3DAB0A87436B3451476C44AA22AEF918AE5A1A8AE46920263032E3BC5DEBCFEE43B8"
        "AA290CEDF06966939EE6CC7C6AF83CB9D90CC889AB8B5A3D4C224E73916AE057BF5455528CACBED31B554043C6B0EA19"
        "6854461D2644461470EFC55080E326FED49D62B5A4BB06B14F505EB4486C9A1B033B927836DA656C2475E5B8B823986D"
        "CA99B298512D94B77FE0588DBB96BA53A67369B82C2BEAB2CCC0103E549317A99DD97B598FA0A506184EB55C96B17302"
        "533C7EC3334E3CEC2BBB22BE0F89442840884FAB4A766A41BC8061D4ABCAC5190C729309AC6151BD434B818BC1E7D0CD"
        "435C9CA6DC7182228FF93867134A5CC65C6167C4A8BB830E7FEB863C15BF87B259EB0518FF5248792A625F37C5895897"
        "99746D36197DC63AABD134A00EF1B49C79A2DF67B28E6B6E989CC9D0577EA5AA1B2FE64B322C7A8B241D503523D875CC"
        "DC479D28E3C01BD8383DCB2B684281E6949171F518EA97009237B5CD42AC8FC8A571716EB784B336529DB67728499988"
        "B73B80EF5C6D33F3B42ADA7A0A36A7C6A8A0DFB804B3D7BB05803957B913827A16F52ACDD7650EE2971A85DC21F6A94A"
        "5B31988E4438A9C1733AB8C48C32653FE800BF81BA66658CD2001ACF3A83E3A0426AB6C3B2600A53621277A43D723AB9"
        "6758B120F120248C15EDF4294FC38F96EC490BD52094655841D9355038A379D8B666875171F39218E21D37023F5108B6"
        "D15389F07C1241E15071C43CD7D160EB5341B719C2055424EF6CBF66815F84943C9481CD1DE685A74C5B9DB37A071395"
        "2FD4A67BEC8CA7496F6C9C5FB84A8EAFE68D54654C6BAC9C3AB712C2BC32C0CAB072C18DE3CABBD9224DFAA305DFDB3F"
        "85019D7B988577B40F27514822DB42D87489502C53CCE6A095B486D9143D6D160B1C7313BF288913657698117EB145C0"
        "C9C55D66C15BF1A2B268F6A5FA259139551ABFE3468F1CC49C01B4232543DEF0BF9AE503B998536310751A8BC302B4B4"
        "440B835233797C967E7F9308155B27BA63C65E08BDD1946828196B30C042CDA0B56E4008215AC51F373604F5930BB662"
        "97C32BE41A162CA21471CC86657B5CB5307D89091DA9A5137F1C1433AB8AC1D59DE421C7C17A883EAB99BA4714F84199"
        "8D0923CA8A2DA2B4146EC25321122B8A5AA8AFE0C03415273008A46EE83031E98AAAA125ABC75D3B30322560C197E75D"
        "D0E48A348099F7B2144D7B8A8660A4A97BCF19C0583BD9BB2123033CD7BB5A14B08B817831A673A28170F5F6443C0551"
        "913A327CBA18C3A053C4040250403B70AB9588832403AA0FC37665E04980FE1602E7D2715D9CBC00515DF432A4F5B32B"
        "3BC92AE3F31700166D498123E94576509B712B18491B1435EE7AB7AEB1AD30D72348C3CC083ABE24A8B12097BF32F792"
        "476288EECC3BF630ADCDAC6ACA7950D9839501A448500742BAE37F109203A809B2B960A307E25347A32C3EAB79288173"
        "A878789B296E9E8C1C28C5BB3AC472601C9765F7B77225A810C7B85370BEF4A5B079D2015ADA54236B8F33840675F9B2"
        "EB427A1B5974CD5C61B24010886C5A7BDA5BBED974AF7217F3338AD719CB308A8BCB1B6D6ED2A1643736C29095E8A845"
        "2A3A36C7BB5AE58CBFDC61529466A90F454ED6895B0861083DD1371999B2F559A3A487CF59A074FB49215EA6A6BE656F"
        "9AF17B121A2447CB7985590E9738842B899BA57AC311810AE2D9794F37483DD6BCCB64AF6D56588AE94665961C025C3A"
        "A2861974C236BCA4BD8FF5509F7AB774593E7C5549E57C2F18D15C0515094AD9A0DFAA0601E524F8231156B627BB25A0"
        "DAE04DACD0A66C041CEF400583FC13BAE640291A39A5C5CA8BCA1AD5C683CDD8290891A76940817DD8C9F52678780548"
        "E37A05806600801426DBB950C3B2BA34E24CC77864DD91B39F1408C716A69DF63342854E50A245FB50977B9410DED2C9"
        "3F86B1F9D5A78B87BF81E51CA620A7E8566B19AB700964A40E3266415228D432156E5CBDF52364A90483A55C39B3FB16"
        "FC7465A3F8AC801B70B9FB28B583444BA5C1A73722D417A9D6D9B7DEB08BC6B330FF27CF61AB8831E27758C64AF3B121"
        "50CB7B33ABC29858106D63686D8762459ABF9413850AE53ED6313F76F83D0FB8AB34374E7DF693E4A1B3E5A8AD0CE820"
        "AFE1CF401ACDE650A8101B0946022D52178E19613C42B88B07CC04EAA81DFB28AC9DC076236B67219A30F8F945DD57BD"
        "2F335C52D59372308D38993467DB53DA3382B74867B616481BD0091A2232C1116DC88A589DB9107224A681008C67C589"
        "186A6929549BEEF92253DB02B0C8AA9F9C875A670266C72BCBDB4F5625043703C1A0457395832E4C335180462ED2220C"
        "59E7361903C107D85457F6CD82EB820D0855D97675C2E0151CDB73C2885DDB7849D74541580124E890116A65BC068093"
        "B57914E20C937C60A3EB25576F1A976A9583839B672144CD4A45C3477A45C29B4E0BC2BDBD206585C9B7A7741C8B6B57"
        "93A92797A15AE7A5B73A74B2971463634BA52AA792AF05530730B6D0A89A346156B733677932BD36593A7496130CC458"
        "DCC5CA987C21960604EC8A8C5396056680CBF3F1AAC4F401AA5029FB2150434BB4706C31A2D54E4297939FA7C9C6F857"
        "00613CEB65C7F03AC56EB86E2D27CCC6DCB7B9394DCDB942FF222D86958A996C0CB6A8A44F97A70441C95FA71250116E"
        "EC20863C0B5A643458788AB001F8869D909922F51EE547A1E889255B3A0599C65842E5AB8D73872F053BC62392EA5389"
        "6D328102D460BF1609583C22C3B43780EC6DAD0319EB4A5A65B4756C3CB40EAA935183BF8BD46ABE76BA46E199103A53"
        "13C3235F49C915E097BCA804DE680781D8365731BEAC6789A9203FB8787C4C070E00A13A6722A66A28236DB179825653"
        "D33CCF898B72C6B8450D97AFD3276BB13340519CBEDA708D12A858F54C49F4547195B7788A9150B2649E36AA39412192"
        "6D568A488B16D3557B2A32AF57D11FC3373F80A28C0723273D362502E7C428AB44D3CBABF9EA585FD1BD0C9846556A1E"
        "196B78CF951592984A0A8487A78C2317D7ACA4118E1049750A0788F0D66AD9E48E34731130ABA0B427360A856D96D80B"
        "3F028FDD3ABA9035C10106BA1C0934BED36C6D7C7434249654EA89FC22137F4AB903653B75FB25B6F01635E6CC7D39CF"
        "1508690562826B49B6FFC59E0DD35022E541F8BA0D304AA5B4E20606907C424395666C54ABC2B8FB009847C863176850"
        "00C231215C8C15945860F6A85DDB98A8C3A527F2749D3C027E694E8F0B0F0FA454913AADB635AADD452F7128BF775256"
        "9669A8B93290EB92E78F6ADFF23E89F57F3890753B51F12F3F3A8A654E6778479370FE5B05DDC92C939F62CBDE4C0FEA"
        "36F45CD20C5748CF3AC891A4C260449635D2BC43DD1CC879F765BF2A0C5E297889DDE910E57E2BB0EAE417B90AB7A275");
    const auto expected_ct = ParseHex(
        "20D3A1A59FFD86BB6FB722EBDBB812FDB8AF157A47545FAF0EF31B4A0729F512745FA014A9EB7A91FCBAFC0396CB881C"
        "B390405D8516561E357C465550B4A6C2AD9A26103DC2ADC0D4046744A5A20259117F8B3E1745DA50562508B555340A1F"
        "0CC18CAB8AF8A6B633020F48CF9C659D3B1C8259A0609A113E63D7A858A97F4FE423F228E786FABE0404A5CD3F504138"
        "4BC0A271DA9B8F6F59716DABB56EB34681FA98C5020EF66B63B769E8DCD294AD424AB6401667A33725C250334F6F7D5B"
        "A7865EED590D15127140D4C062AF5FC2DE840A4FA3285CC61439575DC8AC4668D3F436FED652BF44C7F34DD64774DCFC"
        "2BB99D3C814500B964052E0CD8585548F3CA81DDA360EBDB65E3879EFABDAEE8B2EE4C57043387B8BBEC5361C6A1548D"
        "0D86495E67B9999BD63FD7CCA94C78046FEFDCAAD6D41E17FDB7C4CE4E2F1EF4E0410D75E75376833CF840367678F57A"
        "E81236A90A9E8DFFBBDC50EC8A6FDB0EA08141ECB61692A32A3C2B80E6A130409BF5E3E01D8D5261423D8EEB83CB1FA0"
        "E0D26D7C4100EB5E0E74D1756FE238558CE6DAD2FD75C3FDFA188F8770F1833BA2D3AD6ED4D80427338F33DDF37959FB"
        "DFE3A0ABFD6D90D686F0B65852D0C4A45F476065596BE245FF42D6EF8D48EDE395174A905CE50DBA5DE58DE989A48FE3"
        "2488EF2777F8772583AB8AA0B8B89CF593A2CF06C5AFA121AF8D5675EFFA565796928E6D01BC1A1B243F8F1510BF2DFE"
        "659BC0C8D6F68E1E2E8DA776B1E29209938D3F6359C796C5735F346A21EDED8F12FC662C7AF17BF7065A9A7FA12E69AA"
        "6B4384D58532392D8CDD9CF49CA97C7A0F18D77A422C45BE192297705E060036142B50A2F28CADA4C9C4D1C219DE899C"
        "804D05162634D2F2B1987E553B9DC8690C86F8B36609FB4F34D34EFB181EA927C2744650834A6FC28C6A99A529246A31"
        "3A59C9DADCBB5058E31F95D78A863E6DD92FD01F60C507A5DFE9C04E2602EF3443646F164281A2EB27BE47DA518CF27A"
        "033AC24D8DEA432F75DD3EA47F78B93023C75EF26D863601BF69E774C0A5AAB941B377FF5523A01E44EC6FC7CAF3A81D"
        "91CFBF87F6CFF2534F2C67EE03DD604582DB4AFD6362F042D38C1CF775392CDB1E0441D1AC8E9A6CB83B9151BEA54C63"
        "56655756E0EE7B4E7389335C9FF3ED6C07BE5A3EF600A6E27CF12BB97AE0A795A480979AFA163CF663180569DC1A3BBD"
        "67291457F1A036FBF0EF12E9E39C8FD00458E4CDAF7B06D19D7184C7DD38764425AA69CB039591E5085902720BE41C57"
        "4757A96647A372A48026DE80EF4F80119B7B0581F3BD240D7E66444A6974C8E030EF783723005B8A3E33E7B51D7F7BBF"
        "8EE57285033B9ACC75A4685BA463EEA35A1D52D178024739CD56AFE7C1DC03CC067635796CB1FD03BB27EBA83C326263"
        "B345A093932B96E56D481E402E40E946E191CE4176B6031D87B9FACFEA497FE2244D69A75DA01975A2E36EFD93492357"
        "DC60E44864B6775F33058EE3517F70F016E8B55F5EFDCBE5743CEF977B6F77541059F8C2F49E8C2B6CBDA7C98516FCA6"
        "024FE959C612B804CAEEC844D3B94D164A6A2E279AE1A3C25F5CD16E434C3DF9050964B816D1E56903607758810126F6"
        "5CFA346AA1712C220FBCA4EC0C0665CDA6DFD8DA33A7DAB62C0741E87E5D65EEA5C23251DD89FEDA0FE3B74FF124FDC5"
        "1F935F5763C293A9874F87C9FCBD43E244A65AAF8C5FCC1C7DBB2AFC08E12AB72535A71FB32083E2BAFDC51EEAA91CC4"
        "6244A481CABDE1E0BE8808C0F298EB4C538A3DCE2A37E6F14EAAF0ECD77286D539EDBA1DB583736DAD0C911FBFA68014"
        "F69521E66D2F7E5A03CF79173CFBE6B1710D2F0FF43A8403508C2584784121D7C6CA77F5C7CD41431160C0A811271106"
        "8C0079E4563B9A9E624E4C0961EAC6203BF265D9AC6F6BEF218D84A5C93FD484CE3BFADAFEC92AA6179056695BCB298A"
        "512E1A48568C8866490C29C1FF98B48B78EEE07FD39A59FE77E17401C86335119A6F00D431B0A965E6D17D7732313141"
        "68017A74830A5496FE4CFB129C770A80E8961E9B35B7A7D179B0C7D20E8F940947AB7D191291496160E808544AA42402"
        "E7BE36038F67FB15C583492DC18A518502AF8672683C6457E7A4400C96506826385DCF0F94CA678BFCD2439C48672207"
        "E753838D7054F5CA49B3D5C37B5BE1E61BC75CCAE94FAF73ABCE4CE12278DA5B");
    const auto expected_k = ParseHex("0c1a69ebd81da40a19a20a7aac87134ace520de8df322b51bc20f90dec1df421");
    std::array<unsigned char, mlkem::MLKEM1024::PUBLIC_KEY_SIZE> ek{};
    std::array<unsigned char, mlkem::MLKEM1024::SECRET_KEY_SIZE> dk{};
    std::array<unsigned char, mlkem::MLKEM1024::CIPHERTEXT_SIZE> ct{};
    std::array<unsigned char, 32> k{}, decapsulated{}, m{};
    m.fill(1);
    mlkem::MLKEM1024::KeyGen(std::span<const unsigned char, 32>{d.data(), 32}, std::span<const unsigned char, 32>{z.data(), 32}, ek, dk);
    BOOST_CHECK(std::ranges::equal(ek, expected_ek));
    BOOST_CHECK(std::ranges::equal(dk, expected_dk));
    BOOST_REQUIRE(mlkem::MLKEM1024::Encaps(ek, m, ct, k));
    BOOST_CHECK(std::ranges::equal(ct, expected_ct));
    BOOST_CHECK(std::ranges::equal(k, expected_k));
    BOOST_REQUIRE(mlkem::MLKEM1024::Decaps(dk, ct, decapsulated));
    BOOST_CHECK(k == decapsulated);
    std::array<std::byte, 32> entropy{};
    CKey unused;
    BIP324Cipher initiator{unused, entropy, false};
    BIP324Cipher responder{unused, entropy, false};
    initiator.InitializeSecret(k, true, true, false, KEM_SUITE_MLKEM1024);
    responder.InitializeSecret(k, false, true, false, KEM_SUITE_MLKEM1024);
    const auto session = ParseHex<std::byte>("6d3435c928538329ab665dd4d728284679f0a308c02ebcd681002bc0814204ab");
    const auto initiator_term = ParseHex<std::byte>("6f75baf493a846f833fddf3543d4b972");
    const auto responder_term = ParseHex<std::byte>("72313307702a1f1821cf82b0640d05a1");
    BOOST_CHECK(std::ranges::equal(initiator.GetSessionID(), session));
    BOOST_CHECK(std::ranges::equal(responder.GetSessionID(), session));
    BOOST_CHECK(std::ranges::equal(initiator.GetSendGarbageTerminator(), initiator_term));
    BOOST_CHECK(std::ranges::equal(responder.GetSendGarbageTerminator(), responder_term));
    std::array<std::byte, 20> first{}, second{};
    const auto garbage = ParseHex<std::byte>("00010203040506070809");
    initiator.Encrypt({}, garbage, false, first);
    responder.Encrypt({}, {}, false, second);
    BOOST_CHECK(std::ranges::equal(first, ParseHex<std::byte>("80153dbfdde345cd7aebd85dda996428359f5728")));
    BOOST_CHECK(std::ranges::equal(second, ParseHex<std::byte>("57342d43f0257aeb39a0fd1045c536de9ba119df")));
    std::array<unsigned char, 96> seed{};
    std::copy(d.begin(), d.end(), seed.begin());
    std::copy(z.begin(), z.end(), seed.begin() + 32);
    std::copy(m.begin(), m.end(), seed.begin() + 64);
    std::vector<uint8_t> wire_garbage{0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
    V2Transport sender{0, true, unused, entropy, wire_garbage, seed};
    V2Transport receiver{1, false, unused, entropy, {}, seed};
    const auto& [first_wire, first_more, first_type] = sender.GetBytesToSend(false);
    BOOST_REQUIRE_EQUAL(first_wire.size(), 1U + ek.size() + wire_garbage.size());
    BOOST_CHECK_EQUAL(first_wire[0], KEM_SUITE_MLKEM1024);
    BOOST_CHECK(std::ranges::equal(first_wire.subspan(1, ek.size()), expected_ek));
    std::vector<uint8_t> first_copy(first_wire.begin(), first_wire.end());
    sender.MarkBytesSent(first_wire.size());
    std::span<const uint8_t> first_input{first_copy};
    BOOST_REQUIRE(receiver.ReceivedBytes(first_input));
    BOOST_CHECK(first_input.empty());
    const auto& [second_wire, second_more, second_type] = receiver.GetBytesToSend(false);
    BOOST_REQUIRE_EQUAL(second_wire.size(), ct.size() + 16 + 20);
    BOOST_CHECK(std::ranges::equal(second_wire.first(ct.size()), expected_ct));
    BOOST_CHECK(std::ranges::equal(MakeByteSpan(second_wire.subspan(ct.size(), 16)), responder_term));
    BOOST_CHECK(std::ranges::equal(MakeByteSpan(second_wire.last(20)), second));
    std::vector<uint8_t> second_copy(second_wire.begin(), second_wire.end());
    receiver.MarkBytesSent(second_wire.size());
    std::span<const uint8_t> second_input{second_copy};
    BOOST_REQUIRE(sender.ReceivedBytes(second_input));
    BOOST_CHECK(second_input.empty());
    const auto& [third_wire, third_more, third_type] = sender.GetBytesToSend(false);
    BOOST_REQUIRE_EQUAL(third_wire.size(), 36U);
    BOOST_CHECK(std::ranges::equal(MakeByteSpan(third_wire.first(16)), initiator_term));
    BOOST_CHECK(std::ranges::equal(MakeByteSpan(third_wire.last(20)), first));
}


BOOST_AUTO_TEST_CASE(paired_handshake_and_canonical_key)
{
    for (const bool with_garbage : {false, true}) {
        std::array<unsigned char, 32> secret{};
        secret[31] = 1;
        CKey key;
        key.Set(secret.begin(), secret.end(), true);
        std::array<std::byte, 32> entropy{};
        std::vector<uint8_t> garbage(with_garbage ? 10 : 0, 0x42);
        V2Transport initiator{0, true, key, entropy, garbage};
        V2Transport responder{1, false, key, entropy, garbage};
        auto transfer = [](V2Transport& from, V2Transport& to) {
            const auto& [out, more, type] = from.GetBytesToSend(false);
            if (out.empty()) return false;
            uint8_t byte = out[0];
            from.MarkBytesSent(1);
            std::span<const uint8_t> input{&byte, 1};
            BOOST_REQUIRE(to.ReceivedBytes(input));
            BOOST_REQUIRE(input.empty());
            return true;
        };
        while (true) {
            bool a = transfer(initiator, responder);
            bool b = transfer(responder, initiator);
            if (!a && !b) break;
        }
        BOOST_REQUIRE(initiator.GetInfo().session_id);
        BOOST_CHECK(initiator.GetInfo().session_id == responder.GetInfo().session_id);
        BOOST_CHECK(V2TransportTestAccess::SecretCleared(initiator));
        BOOST_CHECK(V2TransportTestAccess::DkCleared(initiator));
        BOOST_CHECK(V2TransportTestAccess::SecretCleared(responder));
    }
    V2Transport responder{2, false};
    std::array<uint8_t, 1U + mlkem::MLKEM1024::PUBLIC_KEY_SIZE> canonical{};
    canonical[0] = KEM_SUITE_MLKEM1024;
    std::span<const uint8_t> input{canonical};
    BOOST_REQUIRE(responder.ReceivedBytes(input));
    BOOST_CHECK(input.empty());
    const auto& [reply, more, type] = responder.GetBytesToSend(false);
    BOOST_CHECK_GE(reply.size(), mlkem::MLKEM1024::CIPHERTEXT_SIZE);
    BOOST_CHECK(V2TransportTestAccess::SecretCleared(responder));
}


BOOST_AUTO_TEST_CASE(chain_gate_and_v1_prefix)
{
    const std::array chains{ChainType::MAIN, ChainType::TESTNET, ChainType::MNHREGTEST,
                            ChainType::TESTNET4, ChainType::SIGNET, ChainType::REGTEST};
    std::array<unsigned char, 32> secret{};
    secret[31] = 1;
    CKey key;
    key.Set(secret.begin(), secret.end(), true);
    std::array<std::byte, 32> entropy{};
    for (size_t i = 0; i < chains.size(); ++i) {
        SelectParams(chains[i]);
        const bool menhir = i < 3;
        BOOST_CHECK_EQUAL(Params().MlkemTransport(), menhir);
        V2Transport transport{0, true, key, entropy, {}};
        const auto& [out, more, type] = transport.GetBytesToSend(false);
        BOOST_CHECK_EQUAL(out.size(), menhir ? 1U + mlkem::MLKEM1024::PUBLIC_KEY_SIZE : EllSwiftPubKey::size());
        if (menhir) {
            const auto prefix = V2Transport::V1Prefix();
            const unsigned coefficient = prefix[9] | ((prefix[10] & 15) << 8);
            BOOST_CHECK_EQUAL(coefficient, 3695U);
            V2Transport responder{1, false, key, entropy, {}, {}, /*v1_allowed=*/true};
            std::span<const uint8_t> bytes{prefix};
            BOOST_REQUIRE(responder.ReceivedBytes(bytes));
            BOOST_CHECK(bytes.empty());
            BOOST_CHECK(responder.GetInfo().transport_type == TransportProtocolType::V1);
        }
    }
    SelectParams(ChainType::MNHREGTEST);
}


BOOST_AUTO_TEST_CASE(foreign_fixture_and_damaged_ciphertext)
{
    // An upstream ElligatorSwift encoding from bip324_tests followed by garbage.
    auto foreign = ParseHex("ec0adff257bbfe500c188c80b4fdd640f6b45a482bbc15fc7cef5931deff0aa186f6eb9bba7b85dc4dcc28b28722de1e3d9108b985e2967045668f66098e475b");
    foreign.resize(mlkem::MLKEM1024::PUBLIC_KEY_SIZE);
    foreign.insert(foreign.begin(), KEM_SUITE_MLKEM1024); // suite id, then the key: 1 + 1568 bytes
    foreign[65] = 1;
    foreign[66] = 0x10;
    foreign[67] = 0xd0;
    BOOST_CHECK_EQUAL((foreign[66] >> 4) | (foreign[67] << 4), 3329);
    V2Transport rejected{0, false};
    std::span<const uint8_t> bytes{foreign};
    BOOST_CHECK(!rejected.ReceivedBytes(bytes));
    const auto& [nothing, more, type] = rejected.GetBytesToSend(false);
    BOOST_CHECK(nothing.empty());
    BOOST_CHECK(V2TransportTestAccess::SecretCleared(rejected));

    std::array<unsigned char, 32> key_bytes{};
    key_bytes[31] = 1;
    CKey key;
    key.Set(key_bytes.begin(), key_bytes.end(), true);
    std::array<std::byte, 32> entropy{};
    V2Transport sender{1, true, key, entropy, {}};
    V2Transport receiver{2, false, key, entropy, {}};
    const auto& [out, more1, type1] = sender.GetBytesToSend(false);
    std::vector<uint8_t> ek(out.begin(), out.end());
    sender.MarkBytesSent(out.size());
    std::span<const uint8_t> ek_input{ek};
    BOOST_REQUIRE(receiver.ReceivedBytes(ek_input));
    const auto& [response, more2, type2] = receiver.GetBytesToSend(false);
    std::vector<uint8_t> damaged(response.begin(), response.end());
    damaged[0] ^= 1;
    std::span<const uint8_t> damaged_input{damaged};
    BOOST_REQUIRE(sender.ReceivedBytes(damaged_input));
    BOOST_CHECK(damaged_input.empty());
    BOOST_CHECK(V2TransportTestAccess::SecretCleared(sender));
    std::vector<uint8_t> extra(V2Transport::MAX_GARBAGE_LEN + 16, 0);
    std::span<const uint8_t> extra_input{extra};
    BOOST_CHECK(!sender.ReceivedBytes(extra_input));
}


BOOST_AUTO_TEST_CASE(menhir_chain_salts)
{
    const std::array chains{ChainType::MAIN, ChainType::TESTNET, ChainType::MNHREGTEST};
    const std::array expected{
        "77d99cc624badbac622f2698d2c642cb3403b687b01cc14a3232c8c838761ed7",
        "7acc7462b504561ec4776f180dbb2c971bb1b3bebcb582b82c5a3d6d84007f4c",
        "6d3435c928538329ab665dd4d728284679f0a308c02ebcd681002bc0814204ab"};
    const auto d = ParseHex("F3A706FAF090C03DB506863AB0B20BD8A1627956318E88C67EB875E8E7266009");
    const auto z = ParseHex("35D2BC43DD1CC879F765BF2A0C5E297889DDE910E57E2BB0EAE417B90AB7A275");
    std::array<unsigned char, 96> seed{};
    std::copy(d.begin(), d.end(), seed.begin());
    std::copy(z.begin(), z.end(), seed.begin() + 32);
    std::fill(seed.begin() + 64, seed.end(), 1);
    std::array<std::byte, 32> entropy{};
    CKey unused;
    for (size_t i = 0; i < chains.size(); ++i) {
        SelectParams(chains[i]);
        V2Transport initiator{0, true, unused, entropy, {}, seed};
        V2Transport responder{1, false, unused, entropy, {}, seed};
        auto transfer = [](V2Transport& from, V2Transport& to) {
            const auto& [out, more, type] = from.GetBytesToSend(false);
            if (out.empty()) return false;
            std::vector<uint8_t> copy(out.begin(), out.end());
            from.MarkBytesSent(out.size());
            std::span<const uint8_t> input{copy};
            BOOST_REQUIRE(to.ReceivedBytes(input));
            BOOST_REQUIRE(input.empty());
            return true;
        };
        while (true) {
            bool a = transfer(initiator, responder);
            bool b = transfer(responder, initiator);
            if (!a && !b) break;
        }
        const auto info = initiator.GetInfo();
        BOOST_REQUIRE(info.session_id);
        BOOST_CHECK(std::ranges::equal(*info.session_id, ParseHex(expected[i])));
        BOOST_CHECK(info.session_id == responder.GetInfo().session_id);
    }
    SelectParams(ChainType::MNHREGTEST);
}


BOOST_AUTO_TEST_CASE(destruction_cleanses_secret_storage)
{
    alignas(V2Transport) std::array<std::byte, sizeof(V2Transport)> storage{};
    auto* transport = std::construct_at(reinterpret_cast<V2Transport*>(storage.data()), 0, false);
    const auto offsets = V2TransportTestAccess::DirtySecrets(*transport);
    std::destroy_at(transport);
    const auto check = [&](size_t offset, size_t length) {
        return std::ranges::all_of(std::span{storage}.subspan(offset, length),
                                   [](std::byte byte) { return byte == std::byte{0}; });
    };
    BOOST_CHECK(check(offsets[0], 32));
    BOOST_CHECK(check(offsets[1], 32));
}


BOOST_AUTO_TEST_CASE(upstream_transport_vectors)
{
    const std::array chains{ChainType::TESTNET4, ChainType::SIGNET, ChainType::REGTEST};
    const std::array sessions{
        "aab6581eee9bceaac7a0578d04643b06bedb8ba968ad2d525d9bcc67fd56ab5f",
        "5bb68bf878d28ab3dd04c3db7f2dc6dc88624b1d3f99c4628adcdeaff23d88b5",
        "4c051eb8161cd97c881ba54f48b203c59df91ad902f0aead7c8371ce26f21429"};
    const std::array packets{
        "7bef31cb4fb336d8152d4ed9e6349e0421b2775a",
        "6566cb894eb5c37588e3844a2846ef2bbead3cce",
        "b04cd67891a4779724e2c41cbad5126aefad160d"};
    // Key, sessions and packets of the unmodified base commit 4dec7fa for these inputs (no upstream vector carries an
    // entropy input); the key was read before any send-buffer reuse.
    const auto expected_key = ParseHex("3f1ffea5c7407cc506414c5132ca2669d0e38f045a3773f20a1a84b732e998d17886d626782ac56802494197fe7ef79782c18007cb6f984ec4f42b20b504fce2");
    std::array<unsigned char, 32> a{}, b{};
    a[31] = 1;
    b[31] = 2;
    CKey key_a, key_b;
    key_a.Set(a.begin(), a.end(), true);
    key_b.Set(b.begin(), b.end(), true);
    std::array<std::byte, 32> entropy{};
    for (size_t i = 0; i < chains.size(); ++i) {
        SelectParams(chains[i]);
        V2Transport initiator{0, true, key_a, entropy, {}};
        V2Transport responder{1, false, key_b, entropy, {}};
        const auto& [first, more, type] = initiator.GetBytesToSend(false);
        BOOST_CHECK(std::ranges::equal(first, expected_key));
        std::vector<uint8_t> first_copy(first.begin(), first.end());
        initiator.MarkBytesSent(first.size());
        std::span<const uint8_t> first_input{first_copy};
        BOOST_REQUIRE(responder.ReceivedBytes(first_input));
        const auto& [second, more2, type2] = responder.GetBytesToSend(false);
        std::vector<uint8_t> second_copy(second.begin(), second.end());
        responder.MarkBytesSent(second.size());
        std::span<const uint8_t> second_input{second_copy};
        BOOST_REQUIRE(initiator.ReceivedBytes(second_input));
        const auto& [third, more3, type3] = initiator.GetBytesToSend(false);
        BOOST_REQUIRE_EQUAL(third.size(), 36U);
        BOOST_CHECK(std::ranges::equal(third.last(20), ParseHex(packets[i])));
        const auto info = initiator.GetInfo();
        BOOST_REQUIRE(info.session_id);
        BOOST_CHECK(std::ranges::equal(*info.session_id, ParseHex(sessions[i])));
    }
    SelectParams(ChainType::MNHREGTEST);
}

BOOST_AUTO_TEST_CASE(short_key_sends_nothing)
{
    // Fewer than 1568 key bytes (the suite id and 1567 key bytes): the responder waits and sends nothing. The disconnect on
    // the handshake timeout belongs to the connection and is checked by feature_mnh_v2_transport.py.
    V2Transport responder{1, false};
    std::array<uint8_t, 1U + mlkem::MLKEM1024::PUBLIC_KEY_SIZE - 1> partial{};
    partial[0] = KEM_SUITE_MLKEM1024;
    std::span<const uint8_t> input{partial};
    BOOST_REQUIRE(responder.ReceivedBytes(input));
    BOOST_CHECK(input.empty());
    const auto& [reply, more, type] = responder.GetBytesToSend(false);
    BOOST_CHECK(reply.empty());
    BOOST_CHECK(V2TransportTestAccess::ReceiveState(responder) == V2TransportTestAccess::RecvState::KEY);
}

BOOST_AUTO_TEST_CASE(damaged_ciphertext_does_not_authenticate)
{
    const auto honest = ReplyToKey();
    BOOST_REQUIRE_EQUAL(honest.size(), mlkem::MLKEM1024::CIPHERTEXT_SIZE + 16 + 20);
    {
        // Control: the undamaged reply authenticates the version packet.
        auto initiator = MakeInitiator();
        std::vector<uint8_t> copy(honest);
        std::span<const uint8_t> input{copy};
        BOOST_REQUIRE(initiator->ReceivedBytes(input));
        BOOST_CHECK(input.empty());
        BOOST_CHECK(V2TransportTestAccess::ReceiveState(*initiator) == V2TransportTestAccess::RecvState::APP);
    }
    {
        // A flipped ciphertext bit gives a different secret: short garbage and no more data leaves the initiator
        // scanning for a terminator, so nothing authenticates. The timeout that disconnects it is node-level.
        auto initiator = MakeInitiator();
        std::vector<uint8_t> damaged(honest.begin(), honest.begin() + mlkem::MLKEM1024::CIPHERTEXT_SIZE + 10);
        damaged[0] ^= 1;
        std::span<const uint8_t> input{damaged};
        BOOST_REQUIRE(initiator->ReceivedBytes(input));
        BOOST_CHECK(input.empty());
        BOOST_CHECK(V2TransportTestAccess::ReceiveState(*initiator) == V2TransportTestAccess::RecvState::GARB_GARBTERM);
    }
    {
        // Data up to the maximum scan length without a terminator: disconnect at MAX_GARBAGE_LEN + 16.
        auto initiator = MakeInitiator();
        std::vector<uint8_t> damaged(honest.begin(), honest.begin() + mlkem::MLKEM1024::CIPHERTEXT_SIZE);
        damaged[0] ^= 1;
        damaged.resize(mlkem::MLKEM1024::CIPHERTEXT_SIZE + V2Transport::MAX_GARBAGE_LEN + 16, 0);
        std::span<const uint8_t> input{damaged};
        BOOST_CHECK(!initiator->ReceivedBytes(input));
    }
}

BOOST_AUTO_TEST_CASE(terminator_then_bad_packet_fails_authentication)
{
    // The initiator finds its expected garbage terminator; the version packet after it fails the AEAD tag.
    auto bad = ReplyToKey();
    bad.back() ^= 1;
    auto initiator = MakeInitiator();
    std::span<const uint8_t> input{bad};
    BOOST_CHECK(!initiator->ReceivedBytes(input));
}

BOOST_AUTO_TEST_CASE(upstream_initialize_clears_ephemeral_key)
{
    // The upstream path derives the ECDH secret from m_key, then must clear m_key: CKey has no cleansing destructor.
    const std::array<std::byte, 32> ent32{};
    BIP324Cipher peer{GenerateRandomKey(), ent32};
    BIP324Cipher cipher{GenerateRandomKey(), ent32};
    BOOST_REQUIRE(BIP324CipherTestAccess::KeyValid(cipher));
    cipher.Initialize(peer.GetOurPubKey(), /*initiator=*/true);
    BOOST_CHECK(!BIP324CipherTestAccess::KeyValid(cipher));
}

BOOST_AUTO_TEST_CASE(upstream_responder_bytewise_key)
{
    // MNH-79: on upstream chains the responder's key state checks for a foreign v1 magic as soon as 16 bytes are in the
    // buffer; a key that arrives in shorter pieces is read until the 64-byte ElligatorSwift key is complete (no KEM suite id).
    SelectParams(ChainType::REGTEST);
    std::array<unsigned char, 32> a{};
    a[31] = 1;
    CKey key_a;
    key_a.Set(a.begin(), a.end(), true);
    std::array<std::byte, 32> entropy{};
    V2Transport initiator{0, true, key_a, entropy, {}};
    V2Transport responder{1, false, key_a, entropy, {}};
    const auto& [key, more, type] = initiator.GetBytesToSend(false);
    BOOST_CHECK_EQUAL(key.size(), EllSwiftPubKey::size());
    std::vector<uint8_t> wire(key.begin(), key.end());
    initiator.MarkBytesSent(key.size());
    for (const uint8_t byte : wire) {
        std::span<const uint8_t> input{&byte, 1};
        BOOST_REQUIRE(responder.ReceivedBytes(input));
        BOOST_REQUIRE(input.empty());
    }
    BOOST_CHECK(V2TransportTestAccess::ReceiveState(responder) == V2TransportTestAccess::RecvState::GARB_GARBTERM);
    SelectParams(ChainType::MNHREGTEST);
}

BOOST_AUTO_TEST_CASE(kem_suite_is_parsed_at_byte_zero)
{
    // MNH-79: byte 0 of the first flight is the KEM suite id. Only 0x01 (ML-KEM-1024) is defined: any other byte ends the
    // connection at that byte, before a key is read (ADR 0017).
    for (const uint8_t suite : {uint8_t{0x00}, uint8_t{0x02}, uint8_t{0xf9}}) {
        V2Transport responder{1, false, /*v1_allowed=*/true};
        std::array<uint8_t, 1> first{suite};
        std::span<const uint8_t> input{first};
        BOOST_CHECK(!responder.ReceivedBytes(input));
        const auto& [reply, more, type] = responder.GetBytesToSend(false);
        BOOST_CHECK(reply.empty());
    }
    {
        // 0xd4 is the first byte of the Menhir v1 magic and of no defined suite: the second byte decides, and the
        // mismatch with the v1 prefix ends the connection on the suite byte.
        V2Transport responder{1, false, /*v1_allowed=*/true};
        std::array<uint8_t, 2> first{0xd4, 0x00};
        std::span<const uint8_t> input{first};
        BOOST_CHECK(!responder.ReceivedBytes(input));
    }
    {
        // Control: suite 0x01 is accepted and the responder waits for the key.
        V2Transport responder{1, false};
        std::array<uint8_t, 1> first{KEM_SUITE_MLKEM1024};
        std::span<const uint8_t> input{first};
        BOOST_CHECK(responder.ReceivedBytes(input));
        BOOST_CHECK(input.empty());
        BOOST_CHECK(V2TransportTestAccess::ReceiveState(responder) == V2TransportTestAccess::RecvState::KEY);
    }
}

BOOST_AUTO_TEST_CASE(kem_suite_binds_the_salt)
{
    // MNH-79: the suite id is appended to the HKDF salt. Equal suites give matching garbage terminators; a different suite at
    // one end gives another terminator, so the handshake fails at the garbage terminator (ADR 0017).
    std::array<unsigned char, 32> secret{};
    secret.fill(0x5a);
    std::array<std::byte, 32> entropy{};
    CKey unused;
    BIP324Cipher initiator{unused, entropy, false};
    BIP324Cipher same{unused, entropy, false};
    BIP324Cipher other{unused, entropy, false};
    initiator.InitializeSecret(secret, /*initiator=*/true, /*menhir=*/true, /*self_decrypt=*/false, KEM_SUITE_MLKEM1024);
    same.InitializeSecret(secret, /*initiator=*/false, /*menhir=*/true, /*self_decrypt=*/false, KEM_SUITE_MLKEM1024);
    other.InitializeSecret(secret, /*initiator=*/false, /*menhir=*/true, /*self_decrypt=*/false, uint8_t{0x02});
    BOOST_CHECK(std::ranges::equal(BIP324CipherTestAccess::RecvGarbageTerminator(same), initiator.GetSendGarbageTerminator()));
    BOOST_CHECK(!std::ranges::equal(BIP324CipherTestAccess::RecvGarbageTerminator(other), initiator.GetSendGarbageTerminator()));
}

BOOST_AUTO_TEST_CASE(kem_suite_zero_is_reserved)
{
    // MNH-94 (AUD-20261206-9, ADR 0017): suite id 0x00 is reserved and never assigned. The responder refuses it at byte 0
    // with the reserved line, not with the line of an undefined id, and reads no key.
    ASSERT_DEBUG_LOG("v2 handshake: reserved KEM suite 0x00, peer=1");
    V2Transport responder{1, false};
    std::array<uint8_t, 1> first{KEM_SUITE_RESERVED};
    std::span<const uint8_t> input{first};
    BOOST_CHECK(!responder.ReceivedBytes(input));
    const auto& [reply, more, type] = responder.GetBytesToSend(false);
    BOOST_CHECK(reply.empty());
}

BOOST_AUTO_TEST_CASE(kem_suite_zero_mixed_flight_is_refused)
{
    // MNH-94.1 (review of MNH-94): a first flight that starts 00 01 carries the reserved id and a defined one. ADR 0017
    // allows exactly one suite byte, so the responder refuses it at byte 0 with the reserved line and negotiates nothing.
    auto initiator = MakeInitiator();
    const auto& [key, more, type] = initiator->GetBytesToSend(false);
    std::vector<uint8_t> wire{KEM_SUITE_RESERVED};
    wire.insert(wire.end(), key.begin(), key.end());
    BOOST_REQUIRE(wire.size() > 1);
    BOOST_REQUIRE(wire[1] == KEM_SUITE_MLKEM1024);
    {
        // The refusal comes on byte 0 alone: the responder takes no further byte of the flight.
        ASSERT_DEBUG_LOG("v2 handshake: reserved KEM suite 0x00, peer=1");
        V2Transport responder{1, false};
        std::span<const uint8_t> input{wire.data(), 1};
        BOOST_CHECK(!responder.ReceivedBytes(input));
        BOOST_CHECK(input.empty());
        BOOST_CHECK(V2TransportTestAccess::ReceiveState(responder) == V2TransportTestAccess::RecvState::KEY_MAYBE_V1);
        const auto& [reply, more_reply, reply_type] = responder.GetBytesToSend(false);
        BOOST_CHECK(reply.empty());
    }
    {
        // The whole flight in one read: the same refusal, and still no reply.
        ASSERT_DEBUG_LOG("v2 handshake: reserved KEM suite 0x00, peer=1");
        V2Transport responder{1, false};
        std::span<const uint8_t> input{wire};
        BOOST_CHECK(!responder.ReceivedBytes(input));
        BOOST_CHECK(V2TransportTestAccess::ReceiveState(responder) == V2TransportTestAccess::RecvState::KEY_MAYBE_V1);
        const auto& [reply, more_reply, reply_type] = responder.GetBytesToSend(false);
        BOOST_CHECK(reply.empty());
    }
}

BOOST_AUTO_TEST_CASE(kem_suite_zero_refusal_changes_no_state)
{
    // MNH-94.1 (review of MNH-94): the reserved check runs before the held suite is set and before the suite byte leaves
    // the receive buffer (src/net.cpp, ProcessReceivedMaybeV1Bytes). On refusal of 0x00 the held suite keeps its value,
    // the receive buffer keeps the 16-byte window the transport read (suite byte and the key bytes after it), the state
    // stays KEY_MAYBE_V1, and the rest of the flight is not read.
    constexpr size_t WINDOW{16}; // V1_PREFIX_LEN: the most the transport reads in KEY_MAYBE_V1
    auto initiator = MakeInitiator();
    const auto& [key, more, type] = initiator->GetBytesToSend(false);
    std::vector<uint8_t> wire{KEM_SUITE_RESERVED};
    wire.insert(wire.end(), key.begin(), key.end());
    V2Transport responder{1, false};
    ASSERT_DEBUG_LOG("v2 handshake: reserved KEM suite 0x00, peer=1");
    std::span<const uint8_t> input{wire};
    BOOST_REQUIRE(!responder.ReceivedBytes(input));
    BOOST_CHECK(V2TransportTestAccess::KemSuite(responder) == KEM_SUITE_MLKEM1024);
    BOOST_CHECK(V2TransportTestAccess::ReceiveState(responder) == V2TransportTestAccess::RecvState::KEY_MAYBE_V1);
    const std::vector<uint8_t> window(wire.begin(), wire.begin() + static_cast<std::ptrdiff_t>(WINDOW));
    BOOST_CHECK(V2TransportTestAccess::RecvBuffer(responder) == window);
    BOOST_CHECK(input.size() == wire.size() - WINDOW);
}

BOOST_AUTO_TEST_CASE(kem_suite_derives_with_the_held_id)
{
    // MNH-94 (AUD-20261206-9, mutant K11): the responder derives with the id it holds, not with the constant 0x01. The
    // parser admits only 0x01, so the held id is set after byte 0 is read, where the parser sets it. Control: equal ids
    // give matching garbage terminators. A responder holding 0x02 derives other keys, and its terminator does not match.
    for (const bool pinned : {false, true}) {
        auto initiator = MakeInitiator();
        const auto& [key, more, type] = initiator->GetBytesToSend(false);
        std::vector<uint8_t> first_flight(key.begin(), key.end());
        initiator->MarkBytesSent(key.size());
        V2Transport responder{1, false};
        std::vector<uint8_t> suite_byte{first_flight.front()};
        std::span<const uint8_t> suite_input{suite_byte};
        BOOST_REQUIRE(responder.ReceivedBytes(suite_input));
        if (pinned) V2TransportTestAccess::SetKemSuite(responder, uint8_t{0x02});
        std::span<const uint8_t> key_input{first_flight};
        key_input = key_input.subspan(1);
        BOOST_REQUIRE(responder.ReceivedBytes(key_input));
        const auto& [reply, more_reply, reply_type] = responder.GetBytesToSend(false);
        std::vector<uint8_t> ciphertext(reply.begin(), reply.begin() + mlkem::MLKEM1024::CIPHERTEXT_SIZE);
        std::span<const uint8_t> ciphertext_input{ciphertext};
        BOOST_REQUIRE(initiator->ReceivedBytes(ciphertext_input));
        const bool matched = std::ranges::equal(BIP324CipherTestAccess::RecvGarbageTerminator(V2TransportTestAccess::Cipher(responder)),
                                                V2TransportTestAccess::Cipher(*initiator).GetSendGarbageTerminator());
        BOOST_CHECK_EQUAL(matched, !pinned);
    }
}

BOOST_AUTO_TEST_CASE(no_v1_retry_on_menhir)
{
    // MNH-79: a failed v2 handshake on a Menhir chain is not retried in cleartext. Upstream chains keep the retry.
    for (const auto chain : {ChainType::MNHREGTEST, ChainType::REGTEST}) {
        SelectParams(chain);
        V2Transport initiator{0, true};
        initiator.MarkBytesSent(CMessageHeader::HEADER_SIZE); // a v1 peer would have disconnected by now
        BOOST_CHECK_EQUAL(initiator.ShouldReconnectV1(), chain == ChainType::REGTEST);
    }
    SelectParams(ChainType::MNHREGTEST);
}

BOOST_AUTO_TEST_CASE(v1_allowed_predicate)
{
    // MNH-79: a cleartext peer is allowed on loopback, and inside -v1allow.
    const std::vector<CSubNet> v1allow{LookupSubNet("192.0.2.0/16")};
    BOOST_CHECK(V1Allowed(LookupNumeric("127.0.0.1"), v1allow));
    BOOST_CHECK(V1Allowed(LookupNumeric("::1"), v1allow));
    BOOST_CHECK(V1Allowed(LookupNumeric("192.0.2.2"), v1allow));
    BOOST_CHECK(!V1Allowed(LookupNumeric("198.51.100.1"), v1allow));
    BOOST_CHECK(!V1Allowed(LookupNumeric("192.0.2.1"), {}));
}

BOOST_AUTO_TEST_CASE(outbound_v2_predicate)
{
    // MNH-79, ADR 0017: on a Menhir chain every outbound connection starts v2, whatever the peer advertises. On the
    // other chains (BIP324) it does only when both ends advertise NODE_P2P_V2.
    SelectParams(ChainType::MNHREGTEST);
    BOOST_REQUIRE(Params().MlkemTransport());
    BOOST_CHECK(OutboundUsesV2(Params().MlkemTransport(), NODE_P2P_V2, NODE_NONE));
    BOOST_CHECK(OutboundUsesV2(Params().MlkemTransport(), NODE_P2P_V2, NODE_P2P_V2));
    BOOST_CHECK(!OutboundUsesV2(Params().MlkemTransport(), NODE_NONE, NODE_P2P_V2)); // -v2transport=0
    BOOST_CHECK(!OutboundUsesV2(Params().MlkemTransport(), NODE_NONE, NODE_NONE));

    SelectParams(ChainType::REGTEST);
    BOOST_REQUIRE(!Params().MlkemTransport());
    BOOST_CHECK(OutboundUsesV2(Params().MlkemTransport(), NODE_P2P_V2, NODE_P2P_V2));
    BOOST_CHECK(!OutboundUsesV2(Params().MlkemTransport(), NODE_P2P_V2, NODE_NONE));
    BOOST_CHECK(!OutboundUsesV2(Params().MlkemTransport(), NODE_NONE, NODE_P2P_V2));
    BOOST_CHECK(!OutboundUsesV2(Params().MlkemTransport(), NODE_NONE, NODE_NONE));
    SelectParams(ChainType::MNHREGTEST);
}

BOOST_AUTO_TEST_CASE(v1_refused_unless_allowed)
{
    // MNH-79: a v1 header from a peer that is not allowed is refused once the 16-byte prefix has arrived.
    const auto prefix = V2Transport::V1Prefix();
    for (const bool allowed : {false, true}) {
        V2Transport responder{1, false, allowed};
        std::span<const uint8_t> bytes{prefix};
        BOOST_CHECK_EQUAL(responder.ReceivedBytes(bytes), allowed);
        BOOST_CHECK_EQUAL(responder.GetInfo().transport_type == TransportProtocolType::V1, allowed);
    }
}

BOOST_AUTO_TEST_CASE(foreign_v1_magic_fails_at_the_suite_byte)
{
    // MNH-79: the magic of another network starts with a byte that is no suite id, so the responder refuses it at byte 0 and
    // the foreign-magic check of the key state is not reached on a Menhir chain (ADR 0017).
    auto foreign = ParseHex("f9beb4d976657273696f6e0000000000");
    V2Transport responder{1, false, /*v1_allowed=*/true};
    std::span<const uint8_t> bytes{foreign};
    BOOST_CHECK(!responder.ReceivedBytes(bytes));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(mnh_v2transport_tests_nocontext)
BOOST_AUTO_TEST_CASE(handshake_without_curve_context)
{
    // The Menhir cipher also holds no CKey: an accidental XDH call asserts on its missing key,
    // even though secp256k1 XDH itself uses the static context rather than the signing context.
    BOOST_REQUIRE(GetSecp256k1SignContext() == nullptr);
    for (const auto chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::MNHREGTEST}) {
        SelectParams(chain);
        V2Transport initiator{0, true};
        V2Transport responder{1, false};
        auto transfer = [](V2Transport& from, V2Transport& to) {
            const auto& [out, more, type] = from.GetBytesToSend(false);
            if (out.empty()) return false;
            std::vector<uint8_t> copy(out.begin(), out.end());
            from.MarkBytesSent(out.size());
            std::span<const uint8_t> input{copy};
            BOOST_REQUIRE(to.ReceivedBytes(input));
            BOOST_REQUIRE(input.empty());
            return true;
        };
        while (true) {
            bool a = transfer(initiator, responder);
            bool b = transfer(responder, initiator);
            if (!a && !b) break;
        }
        BOOST_REQUIRE(initiator.GetInfo().session_id);
        BOOST_CHECK(initiator.GetInfo().session_id == responder.GetInfo().session_id);
    }
    SelectParams(ChainType::MNHREGTEST);
}




BOOST_AUTO_TEST_SUITE_END()
