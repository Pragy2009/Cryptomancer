#include <QApplication>
#include <QWidget>
#include <QFileDialog>
#include <QComboBox>
#include <QPushButton>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QLineEdit>
#include <QLabel>
#include <QMessageBox>
#include <QFileInfo>
#include <QString>
#include <QByteArray>

#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <bitset>
#include <random>
#include <filesystem>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <stdexcept>
#include <numeric>

#define STB_IMAGE_IMPLEMENTATION
#include "stb_image.h"
#define STB_IMAGE_WRITE_IMPLEMENTATION
#include "stb_image_write.h"

using namespace std;

// --- Conversion and format utilities ---
bool isHexString(const string& s) { return !s.empty() && s.size() % 2 == 0 && all_of(s.begin(), s.end(), [](unsigned char c){ return isxdigit(c); }); }
bool isBinaryString(const string& s) { return !s.empty() && all_of(s.begin(), s.end(), [](char c){ return c == '0' || c == '1'; }); }
string hexToBinString(const string& hex) { string bin; for(char c:hex){ int val = isdigit(c)?c-'0':toupper(c)-'A'+10; bin+=bitset<4>(val).to_string(); } return bin; }
string binStringToHex(const string& bin) { if(bin.size()%4) throw runtime_error("Binary len not multiple of 4"); stringstream ss; for(size_t i=0;i<bin.size();i+=4) ss<<hex<<uppercase<<bitset<4>(bin.substr(i,4)).to_ulong(); return ss.str(); }
string asciiToBinString(const string& s) { string bin; for(unsigned char c:s){ bin+=bitset<8>(c).to_string(); } return bin; }
string binStringToAscii(const string& bin) { if(bin.size()%8) throw runtime_error("Binary size not multiple of 8"); string ascii; for(size_t i=0;i<bin.size();i+=8) ascii+=char(bitset<8>(bin.substr(i,8)).to_ulong()); return ascii; }
string decimalStringToAscii(const string& decStr) { stringstream ss(decStr); string ascii; int num; while(ss>>num){ if(num<0||num>255) throw runtime_error("Bad decimal byte"); ascii+=char(num); } return ascii; }
string convertToBinaryRepresentation(const string& content) {
    if(isBinaryString(content)) return content;
    else if(isHexString(content)) return hexToBinString(content);
    else {
        bool decimalish = all_of(content.begin(),content.end(),[](char c){ return isdigit(c)||isspace(c); });
        if(decimalish){ return asciiToBinString(decimalStringToAscii(content)); }
    }
    return asciiToBinString(content); // fallback: treat as ASCII text
}
string convertFromBinaryRepresentation(const string& originalContent, const string& binaryContent) {
    try { string a = binStringToAscii(binaryContent); if(all_of(a.begin(),a.end(),[](unsigned char c){ return (c>=32&&c<=126)||c=='\n'||c=='\r'; })) return a; } catch(...) {}
    return binStringToHex(binaryContent);
}

// --- Caesar Cipher ---
void caesarCipherFile(const string& inputFilePath, int key, bool encrypt) {
    ifstream inFile(inputFilePath, ios::binary);
    if (!inFile) { QMessageBox::critical(nullptr, "Error", "Cannot open input file for Caesar cipher."); return; }
    vector<unsigned char> content((istreambuf_iterator<char>(inFile)), istreambuf_iterator<char>()); inFile.close();
    int shift = encrypt ? key : -key;
    for(auto& c:content){ if(c>=32&&c<=126) c = 32+(c-32+shift+95)%95; }
    string dir = filesystem::path(inputFilePath).parent_path().string(); if(dir.empty()) dir = ".";
    string outFile = dir + (encrypt ? "/encrypted_caesar.txt" : "/decrypted_caesar.txt");
    ofstream o(outFile,ios::binary); if(!o){ QMessageBox::critical(nullptr,"Error","Cannot open output file for Caesar."); return; } o.write((char*)content.data(),content.size()); o.close();
    QMessageBox::information(nullptr, "Success", ("Operation complete. Output: " + outFile).c_str());
}

// --- OTP Key Generation ---
bool otpGenerateKeyFile(const string& inputPath, const string& keyPath) {
    ifstream inputFile(inputPath, ios::binary); if(!inputFile) return false;
    inputFile.seekg(0,ios::end); streamsize size = inputFile.tellg(); inputFile.seekg(0,ios::beg);
    ofstream keyFile(keyPath, ios::binary); if(!keyFile) return false;
    random_device rd; mt19937 gen(rd()); uniform_int_distribution<unsigned char> dis(0,255);
    for(streamsize i=0;i<size;++i) keyFile.put(char(dis(gen)));
    inputFile.close(); keyFile.close(); return true;
}

void oneTimePadFile(const string& filePath, const string& keyPath, bool encrypt) {
    ifstream inFile(filePath, ios::binary);
    ifstream keyFile(keyPath, ios::binary);
    if(!inFile||!keyFile){ QMessageBox::critical(nullptr,"Error","Cannot open input or key file for OTP."); return; }
    vector<unsigned char> data((istreambuf_iterator<char>(inFile)),istreambuf_iterator<char>());
    vector<unsigned char> key((istreambuf_iterator<char>(keyFile)),istreambuf_iterator<char>());
    inFile.close(); keyFile.close();
    if(data.size()!=key.size()){ QMessageBox::critical(nullptr,"Error","Key length mismatch."); return; }
    for(size_t i=0;i<data.size();++i) data[i]^=key[i];
    string baseName = filesystem::path(filePath).filename().string();
    string parentDir = filesystem::path(filePath).parent_path().string(); if(parentDir.empty()) parentDir=".";
    string outFileName = parentDir + "/" + (encrypt ? "encrypted_otp_" : "decrypted_otp_") + baseName;
    ofstream outFile(outFileName,ios::binary); if(!outFile){ QMessageBox::critical(nullptr,"Error","Cannot write OTP output."); return;}
    outFile.write((char*)data.data(),data.size()); outFile.close();
    QMessageBox::information(nullptr,"Success",("Output written to: "+outFileName).c_str());
}

// --- DES Block Cipher ---
const int IP[]={58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,57,49,41,33,25,17,9,1,
                  59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7};
const int IP_1[]={40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,
                    36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25};
const int PC1[]={57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,63,55,47,39,31,23,15,7,
                   62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4};
const int PC2[]={14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,
                   41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32};
const int SHIFT_BITS[]={1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1};
const int E[]={32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,
                 16,17,18,19,20,21,20,21,22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1};
const int P[]={16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,
                 2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25};

const int S[8][4][16]={
    {{14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7},{0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8},{4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0},{15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13}},
    {{15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10},{3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5},{0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15},{13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9}},
    {{10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8},{13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1},{13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7},{1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12}},
    {{7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15},{13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9},{10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4},{3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14}},
    {{2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9},{14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6},{4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14},{11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3}},
    {{12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11},{10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8},{9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6},{4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13}},
    {{4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1},{13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6},{1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2},{6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12}},
    {{13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7},{1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2},{7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8},{2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11}}
};


template<size_t N_IN, size_t N_OUT> bitset<N_OUT> permute(const bitset<N_IN>& input, const int* table) {
    bitset<N_OUT> o; for(size_t i=0;i<N_OUT;++i) o[N_OUT-1-i]=input[N_IN-table[i]]; return o;
}
bitset<28> shiftLeft(bitset<28> k, int s){ return (k<<s)|(k>>(28-s)); }
vector<bitset<48>> generate_round_keys(const bitset<64>& key) {
    vector<bitset<48>> rk(16); bitset<56> pk=permute<64,56>(key,PC1); bitset<28> l,r;
    for(int i=0;i<28;++i){ l[27-i]=pk[55-i]; r[27-i]=pk[27-i]; }
    for(int i=0;i<16;++i){ l=shiftLeft(l,SHIFT_BITS[i]); r=shiftLeft(r,SHIFT_BITS[i]);
        bitset<56> ck; for(int j=0;j<28;++j){ ck[55-j]=l[27-j]; ck[27-j]=r[27-j]; }
        rk[i]=permute<56,48>(ck,PC2); }
    return rk;
}
bitset<32> sbox_substitution(const bitset<48>& input) {
    bitset<32> o;
    for(int i=0;i<8;++i){
        int sb=47-(i*6); int r=(input[sb]<<1)+input[sb-5];
        int c=(input[sb-1]<<3)+(input[sb-2]<<2)+(input[sb-3]<<1)+input[sb-4];
        bitset<4> sv(S[i][r][c]);
        for(int j=0;j<4;++j) o[31-(i*4+j)]=sv[3-j];
    } return o;
}
bitset<64> des_process(const bitset<64>& block, const vector<bitset<48>>& rk, bool is_encrypt) {
    bitset<64> pb=permute<64,64>(block,IP);
    bitset<32> l,r;
    for(int i=0;i<32;++i){ l[31-i]=pb[63-i]; r[31-i]=pb[31-i]; }
    for(int i=0;i<16;++i){
        bitset<32> tr=r;
        bitset<48> er=permute<32,48>(r,E);
        const auto& k = is_encrypt ? rk[i] : rk[15-i];
        er ^= k;
        bitset<32> so=sbox_substitution(er);
        bitset<32> pp=permute<32,32>(so,P);
        r=l^pp; l=tr;
    }
    bitset<64> fb;
    for(int i=0;i<32;++i){ fb[63-i]=r[31-i]; fb[31-i]=l[31-i]; }
    return permute<64,64>(fb,IP_1);
}

void desCipherFile(const string& inputFilePath, const string& keyFilePath, bool encrypt) {
    ifstream inFile(inputFilePath); if(!inFile){ QMessageBox::critical(nullptr,"Error","Cannot open input file for DES."); return;}
    string content((istreambuf_iterator<char>(inFile)), istreambuf_iterator<char>()); inFile.close(); if(content.empty()){ QMessageBox::warning(nullptr,"Input Error","File empty."); return;}
    string binText = convertToBinaryRepresentation(content); if(binText.size()!=64){ QMessageBox::critical(nullptr,"Input Error","DES needs a 64-bit block."); return;}
    ifstream keyFile(keyFilePath); if(!keyFile){ QMessageBox::critical(nullptr,"Error","Cannot open key file."); return;}
    string keyText((istreambuf_iterator<char>(keyFile)), istreambuf_iterator<char>()); keyFile.close(); if(keyText.empty()){ QMessageBox::warning(nullptr,"Key Error","Key file empty."); return;}
    string binKey = convertToBinaryRepresentation(keyText); if(binKey.size()!=64){ QMessageBox::critical(nullptr,"Key Error","DES key must be 64 bits."); return;}
    bitset<64> binBlock(binText), binKeySet(binKey);
    vector<bitset<48>> roundKeys = generate_round_keys(binKeySet);
    bitset<64> resultBin = des_process(binBlock, roundKeys, encrypt);
    string resultStr = convertFromBinaryRepresentation(content, resultBin.to_string());
    string dir = filesystem::path(inputFilePath).parent_path().string(); if(dir.empty()) dir=".";
    string outputFile = dir + (encrypt ? "/encrypted_des.txt" : "/decrypted_des.txt");
    ofstream outFile(outputFile,ios::binary); if(!outFile){ QMessageBox::critical(nullptr,"Error","Cannot open output file."); return;}
    outFile << resultStr; outFile.close();
    QMessageBox::information(nullptr,"Success",("Operation complete. Output: "+outputFile).c_str());
}

// --- 3DES key generation ---
void generate_3des_key_file(const string& path) {
    vector<unsigned char> key(24);
    random_device rd; mt19937 gen(rd()); uniform_int_distribution<> dis(0,255);
    for(int i=0;i<24;++i) key[i]=dis(gen);
    stringstream ss; for(unsigned char b:key) ss<<hex<<setw(2)<<setfill('0')<<(int)b;
    ofstream kfile(path); if(!kfile) throw runtime_error("Could not open key file for writing: "+path); kfile<<ss.str();
}

// ************************* 3DES Visual Scrambler PRNG *************************

// Converts a 48-character hex string to a 24-byte vector.

vector<unsigned char> hex_to_bytes(const string& hex) {
    if (hex.length() != 48 || hex.find_first_not_of("0123456789abcdefABCDEF") != string::npos) {
        throw runtime_error("Invalid key format. Key file must contain a 48-character hexadecimal string.");
    }
    vector<unsigned char> bytes;
    bytes.reserve(24);
    for (size_t i = 0; i < hex.length(); i += 2) {
        string byteString = hex.substr(i, 2);
        unsigned char byte = static_cast<unsigned char>(strtol(byteString.c_str(), NULL, 16));
        bytes.push_back(byte);
    }
    return bytes;
}

class DesPrng {
private:
    bitset<64> state;
    vector<bitset<48>> k1, k2, k3;

public:
    DesPrng(const vector<unsigned char>& key_bytes) {
        if (key_bytes.size() != 24) throw runtime_error("Key must be 24 bytes.");

        bitset<64> iv_bits;
        for (int i = 0; i < 8; ++i)
            for (int j = 0; j < 8; ++j)
                iv_bits[63 - (i * 8 + j)] = (key_bytes[i] >> (7 - j)) & 1;
        state = iv_bits;

        bitset<64> k1_bits, k2_bits, k3_bits;
        for (int i = 0; i < 8; ++i)
            for (int j = 0; j < 8; ++j) {
                k1_bits[63 - (i * 8 + j)] = (key_bytes[i] >> (7 - j)) & 1;
                k2_bits[63 - (i * 8 + j)] = (key_bytes[i + 8] >> (7 - j)) & 1;
                k3_bits[63 - (i * 8 + j)] = (key_bytes[i + 16] >> (7 - j)) & 1;
            }

        k1 = generate_round_keys(k1_bits);
        k2 = generate_round_keys(k2_bits);
        k3 = generate_round_keys(k3_bits);
    }

    uint64_t next() {
        state = des_process(state, k1, true);
        state = des_process(state, k2, false);
        state = des_process(state, k3, true);
        return state.to_ullong();
    }
};

vector<int> generate_shuffle_map(size_t num_blocks, DesPrng& prng) {
    vector<int> map(num_blocks);
    iota(map.begin(), map.end(), 0);

    for (size_t i = num_blocks - 1; i > 0; --i) {
        size_t j = prng.next() % (i + 1);
        swap(map[i], map[j]);
    }
    return map;
}

void copy_block(const unsigned char* src, unsigned char* dest, int src_x, int src_y, int dest_x, int dest_y, int block_size, int width, int channels) {
    for (int y = 0; y < block_size; ++y) {
        for (int x = 0; x < block_size; ++x) {
            for (int c = 0; c < channels; ++c) {
                int src_idx = ((src_y + y) * width + (src_x + x)) * channels + c;
                int dest_idx = ((dest_y + y) * width + (dest_x + x)) * channels + c;
                dest[dest_idx] = src[src_idx];
            }
        }
    }
}

// Main scrambling/descrambling function
void process_image(bool is_encrypt, const string& input_path, const string& output_path, const string& key_path) {
    const int BLOCK_SIZE = 16;

    ifstream kfile(key_path);
    if (!kfile) throw runtime_error("Error: Could not open key file: " + key_path);
    string hex_key;
    getline(kfile, hex_key);
    vector<unsigned char> key_bytes = hex_to_bytes(hex_key);

    int width, height, channels;
    unsigned char* img_data = stbi_load(input_path.c_str(), &width, &height, &channels, 0);
    if (!img_data) throw runtime_error("Error: Failed to load image: " + input_path);

    int blocks_x = width / BLOCK_SIZE;
    int blocks_y = height / BLOCK_SIZE;
    size_t num_blocks = blocks_x * blocks_y;

    DesPrng prng(key_bytes);
    vector<int> shuffle_map = generate_shuffle_map(num_blocks, prng);

    vector<unsigned char> out_img_data(width * height * channels);

    for (size_t i = 0; i < num_blocks; ++i) {
        int original_idx = is_encrypt ? i : shuffle_map[i];
        int new_idx = is_encrypt ? shuffle_map[i] : i;

        int src_x = (original_idx % blocks_x) * BLOCK_SIZE;
        int src_y = (original_idx / blocks_x) * BLOCK_SIZE;
        int dest_x = (new_idx % blocks_x) * BLOCK_SIZE;
        int dest_y = (new_idx / blocks_x) * BLOCK_SIZE;

        copy_block(img_data, out_img_data.data(), src_x, src_y, dest_x, dest_y, BLOCK_SIZE, width, channels);
    }

    if (stbi_write_png(output_path.c_str(), width, height, channels, out_img_data.data(), width * channels) == 0) {
        stbi_image_free(img_data);
        throw runtime_error("Error: Failed to save output image.");
    }
    stbi_image_free(img_data);
}

// Generate random 3DES key file
void generate_key_file(const string& path) {
    vector<unsigned char> key(24);
    random_device rd;
    mt19937 gen(rd());
    uniform_int_distribution<> dis(0, 255);
    for (int i = 0; i < 24; ++i) key[i] = static_cast<unsigned char>(dis(gen));

    stringstream ss;
    for (unsigned char b : key) ss << hex << setw(2) << setfill('0') << (int)b;
    ofstream kfile(path);
    if (!kfile) throw runtime_error("Error: Could not open key file for writing: " + path);
    kfile << ss.str();
}

// ************************* AES-256 IMPLEMENTATION *************************

namespace TinyAES {
// S-box
static const uint8_t sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

static const uint8_t Rcon[11] = {0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};

void KeyExpansion(uint8_t* RoundKey, const uint8_t* Key) {
    unsigned i, j, k;
    uint8_t tempa[4];
    for (i = 0; i < 8; ++i) {
        RoundKey[i * 4 + 0] = Key[i * 4 + 0];
        RoundKey[i * 4 + 1] = Key[i * 4 + 1];
        RoundKey[i * 4 + 2] = Key[i * 4 + 2];
        RoundKey[i * 4 + 3] = Key[i * 4 + 3];
    }
    for (i = 8; i < 60; ++i) {
        {
            k = (i - 1) * 4;
            tempa[0] = RoundKey[k + 0];
            tempa[1] = RoundKey[k + 1];
            tempa[2] = RoundKey[k + 2];
            tempa[3] = RoundKey[k + 3];
        }
        if (i % 8 == 0) {
            k = tempa[0];
            tempa[0] = tempa[1];
            tempa[1] = tempa[2];
            tempa[2] = tempa[3];
            tempa[3] = k;
            tempa[0] = sbox[tempa[0]];
            tempa[1] = sbox[tempa[1]];
            tempa[2] = sbox[tempa[2]];
            tempa[3] = sbox[tempa[3]];
            tempa[0] = tempa[0] ^ Rcon[i / 8];
        }
        if (i % 8 == 4) {
            tempa[0] = sbox[tempa[0]];
            tempa[1] = sbox[tempa[1]];
            tempa[2] = sbox[tempa[2]];
            tempa[3] = sbox[tempa[3]];
        }
        j = i * 4;
        k = (i - 8) * 4;
        RoundKey[j + 0] = RoundKey[k + 0] ^ tempa[0];
        RoundKey[j + 1] = RoundKey[k + 1] ^ tempa[1];
        RoundKey[j + 2] = RoundKey[k + 2] ^ tempa[2];
        RoundKey[j + 3] = RoundKey[k + 3] ^ tempa[3];
    }
}

void AddRoundKey(uint8_t round, uint8_t (*state)[4], const uint8_t* RoundKey) {
    for (uint8_t i = 0; i < 4; ++i) {
        for (uint8_t j = 0; j < 4; ++j) {
            state[i][j] ^= RoundKey[(round * 16) + (i * 4) + j];
        }
    }
}

void SubBytes(uint8_t (*state)[4]) {
    for (uint8_t i = 0; i < 4; ++i) {
        for (uint8_t j = 0; j < 4; ++j) {
            state[i][j] = sbox[state[i][j]];
        }
    }
}

void ShiftRows(uint8_t (*state)[4]) {
    uint8_t temp;
    temp = state[0][1]; state[0][1] = state[1][1]; state[1][1] = state[2][1]; state[2][1] = state[3][1]; state[3][1] = temp;
    temp = state[0][2]; state[0][2] = state[2][2]; state[2][2] = temp;
    temp = state[1][2]; state[1][2] = state[3][2]; state[3][2] = temp;
    temp = state[0][3]; state[0][3] = state[3][3]; state[3][3] = state[2][3]; state[2][3] = state[1][3]; state[1][3] = temp;
}

uint8_t xtime(uint8_t x) { return ((x << 1) ^ (((x >> 7) & 1) * 0x1b)); }

void MixColumns(uint8_t (*state)[4]) {
    uint8_t i;
    uint8_t Tmp, Tm, t;
    for (i = 0; i < 4; ++i) {
        t = state[i][0];
        Tmp = state[i][0] ^ state[i][1] ^ state[i][2] ^ state[i][3];
        Tm = state[i][0] ^ state[i][1]; Tm = xtime(Tm); state[i][0] ^= Tm ^ Tmp;
        Tm = state[i][1] ^ state[i][2]; Tm = xtime(Tm); state[i][1] ^= Tm ^ Tmp;
        Tm = state[i][2] ^ state[i][3]; Tm = xtime(Tm); state[i][2] ^= Tm ^ Tmp;
        Tm = state[i][3] ^ t; Tm = xtime(Tm); state[i][3] ^= Tm ^ Tmp;
    }
}

void Cipher(uint8_t (*state)[4], const uint8_t* RoundKey) {
    AddRoundKey(0, state, RoundKey);
    for (uint8_t round = 1; round < 14; ++round) {
        SubBytes(state);
        ShiftRows(state);
        MixColumns(state);
        AddRoundKey(round, state, RoundKey);
    }
    SubBytes(state);
    ShiftRows(state);
    AddRoundKey(14, state, RoundKey);
}

void AES256_ECB_encrypt(const uint8_t* input, const uint8_t* key, uint8_t* output) {
    uint8_t RoundKey[240];
    KeyExpansion(RoundKey, key);

    uint8_t state[4][4];
    for (uint8_t i = 0; i < 16; ++i) {
        state[i % 4][i / 4] = input[i];
    }

    Cipher(state, RoundKey);

    for (uint8_t i = 0; i < 16; ++i) {
        output[i] = state[i % 4][i / 4];
    }
}
}


// AES PRNG class
class AesPrng {
private:
    vector<uint8_t> key;
    vector<uint8_t> counter;
public:
    AesPrng(const vector<uint8_t>& key_bytes) : key(key_bytes) {
        if (key.size() != 32) throw runtime_error("Key must be 32 bytes for AES-256.");
        counter.assign(16, 0);
    }

    uint64_t next() {
        vector<uint8_t> encrypted_block(16);
        TinyAES::AES256_ECB_encrypt(counter.data(), key.data(), encrypted_block.data());
        for (int i = 15; i >= 0; --i) {
            if (++counter[i] != 0) break;
        }
        uint64_t result = 0;
        for(int i=0; i<8; ++i) {
            result |= static_cast<uint64_t>(encrypted_block[i]) << (i * 8);
        }
        return result;
    }
};

vector<int> generate_shuffle_map(size_t num_blocks, AesPrng& prng) {
    vector<int> map(num_blocks);
    iota(map.begin(), map.end(), 0);

    for (size_t i = num_blocks - 1; i > 0; --i) {
        size_t j = prng.next() % (i + 1);
        swap(map[i], map[j]);
    }
    return map;
}

// AES key file generation (32 bytes for AES-256)
void generate_aes_key_file(const string& path) {
    vector<uint8_t> key(32);  // 32 bytes = 256 bits
    random_device rd; mt19937 gen(rd()); uniform_int_distribution<> dis(0,255);
    for(int i=0;i<32;++i) key[i]=dis(gen);
    stringstream ss; for(uint8_t b:key) ss<<hex<<setw(2)<<setfill('0')<<(int)b;
    ofstream kfile(path); if(!kfile) throw runtime_error("Could not open key file for writing: "+path);
    kfile<<ss.str();
}

// AES hex_to_bytes (64 hex chars = 32 bytes)
vector<uint8_t> aes_hex_to_bytes(const string& hex) {
    if (hex.length() != 64 || hex.find_first_not_of("0123456789abcdefABCDEF") != string::npos) {
        throw runtime_error("Invalid AES key format. Must be 64-char hex string.");
    }
    vector<uint8_t> bytes; bytes.reserve(32);
    for (size_t i = 0; i < hex.length(); i += 2) {
        string byteString = hex.substr(i, 2);
        uint8_t byte = static_cast<uint8_t>(strtol(byteString.c_str(), NULL, 16));
        bytes.push_back(byte);
    }
    return bytes;
}

// AES image scrambling (reuses generate_shuffle_map logic but with AesPrng)
void process_aes_image(bool is_encrypt, const string& input_path, const string& output_path, const string& key_path) {
    const int BLOCK_SIZE = 16;

    ifstream kfile(key_path);
    if (!kfile) throw runtime_error("Error: Could not open AES key file: " + key_path);
    string hex_key;
    getline(kfile, hex_key);
    vector<uint8_t> key_bytes = aes_hex_to_bytes(hex_key);

    int width, height, channels;
    unsigned char* img_data = stbi_load(input_path.c_str(), &width, &height, &channels, 0);
    if (!img_data) throw runtime_error("Error: Failed to load image: " + input_path);

    int blocks_x = width / BLOCK_SIZE;
    int blocks_y = height / BLOCK_SIZE;
    size_t num_blocks = blocks_x * blocks_y;

    AesPrng prng(key_bytes);
    vector<int> shuffle_map = generate_shuffle_map(num_blocks, prng);

    vector<unsigned char> out_img_data(width * height * channels);

    for (size_t i = 0; i < num_blocks; ++i) {
        int original_idx = is_encrypt ? i : shuffle_map[i];
        int new_idx = is_encrypt ? shuffle_map[i] : i;

        int src_x = (original_idx % blocks_x) * BLOCK_SIZE;
        int src_y = (original_idx / blocks_x) * BLOCK_SIZE;
        int dest_x = (new_idx % blocks_x) * BLOCK_SIZE;
        int dest_y = (new_idx / blocks_x) * BLOCK_SIZE;

        copy_block(img_data, out_img_data.data(), src_x, src_y, dest_x, dest_y, BLOCK_SIZE, width, channels);
    }

    if (stbi_write_png(output_path.c_str(), width, height, channels, out_img_data.data(), width * channels) == 0) {
        stbi_image_free(img_data);
        throw runtime_error("Error: Failed to save output image.");
    }
    stbi_image_free(img_data);
}



// ************************* DES FILE CIPHER HELPER *************************

// --- GUI Application ---
class CipherApp : public QWidget {
    Q_OBJECT
public:
    CipherApp(QWidget* parent = nullptr) : QWidget(parent) {
        setWindowTitle("Cipher GUI Tool");
        auto layout = new QVBoxLayout(this);
        // Input file
        auto fileLayout = new QHBoxLayout;
        fileEdit = new QLineEdit;
        fileEdit->setPlaceholderText("Select input file...");
        auto fileBtn = new QPushButton("Browse File");
        connect(fileBtn, &QPushButton::clicked, this, &CipherApp::selectFile);
        fileLayout->addWidget(fileEdit);
        fileLayout->addWidget(fileBtn);
        layout->addLayout(fileLayout);

        // Output file line edit for image cipher
        auto outputLayout = new QHBoxLayout;
        outputImageEdit = new QLineEdit;
        outputImageEdit->setPlaceholderText("Select output file...");
        outputImageEdit->hide();
        auto outputFileBtn = new QPushButton("Browse Output");
        outputFileBtn->hide();
        connect(outputFileBtn, &QPushButton::clicked, this, &CipherApp::selectOutputFile);
        outputLayout->addWidget(outputImageEdit);
        outputLayout->addWidget(outputFileBtn);
        layout->addLayout(outputLayout);
        this->outputFileBtn = outputFileBtn;

        // Cipher selector
        cipherBox = new QComboBox;
        cipherBox->addItem("Caesar Cipher");
        cipherBox->addItem("One-Time Pad");
        cipherBox->addItem("DES");
        cipherBox->addItem("3DES Image Scrambler");
        cipherBox->addItem("AES-256 Image Scrambler");
        layout->addWidget(cipherBox);

        // Key input for Caesar cipher (int)
        keyInput = new QLineEdit;
        keyInput->setPlaceholderText("Enter Caesar key (integer)");
        keyInput->show();
        layout->addWidget(keyInput);

        // Key file selection and generate key button for OTP, DES, 3DES scrambler
        auto keyFileLayout = new QHBoxLayout;
        keyFileBtn = new QPushButton("Select Key File");
        generateKeyBtn = new QPushButton("Generate Key File");
        generateKeyBtn->hide();
        keyFileLayout->addWidget(keyFileBtn);
        keyFileLayout->addWidget(generateKeyBtn);

        keyFileWidget = new QWidget;
        keyFileWidget->setLayout(keyFileLayout);
        keyFileWidget->hide();
        layout->addWidget(keyFileWidget);

        // Encrypt/Decrypt buttons
        auto btnLayout = new QHBoxLayout;
        auto encryptBtn = new QPushButton("Encrypt");
        auto decryptBtn = new QPushButton("Decrypt");
        btnLayout->addWidget(encryptBtn);
        btnLayout->addWidget(decryptBtn);
        layout->addLayout(btnLayout);

        connect(cipherBox, &QComboBox::currentTextChanged, this, &CipherApp::onCipherChanged);
        connect(keyFileBtn, &QPushButton::clicked, this, &CipherApp::selectKeyFile);
        connect(generateKeyBtn, &QPushButton::clicked, this, &CipherApp::onGenerateKeyBtnClicked);
        connect(encryptBtn, &QPushButton::clicked, this, [this]() { onRunCipher(true); });
        connect(decryptBtn, &QPushButton::clicked, this, [this]() { onRunCipher(false); });

        onCipherChanged(cipherBox->currentText());
    }

private:
    QLineEdit* fileEdit;
    QLineEdit* outputImageEdit;
    QPushButton* outputFileBtn;
    QComboBox* cipherBox;
    QLineEdit* keyInput;
    QPushButton* keyFileBtn;
    QPushButton* generateKeyBtn;
    QWidget* keyFileWidget;
    QString keyFilePath;

    void selectFile() {
        QString filePath = QFileDialog::getOpenFileName(this, "Select Input File");
        if (!filePath.isEmpty()) fileEdit->setText(filePath);
    }

    void selectOutputFile() {
        QString filePath = QFileDialog::getSaveFileName(this, "Select Output File");
        if (!filePath.isEmpty()) outputImageEdit->setText(filePath);
    }

    void selectKeyFile() {
        QString filePath = QFileDialog::getOpenFileName(this, "Select Key File");
        if (!filePath.isEmpty()) {
            keyFilePath = filePath;
            keyFileBtn->setText("Key: " + QFileInfo(filePath).fileName());
        }
    }

    void onGenerateKeyBtnClicked() {
        QString cipher = cipherBox->currentText();
        if (cipher == "One-Time Pad") {
            QString inputPath = fileEdit->text();
            if(inputPath.isEmpty()){ QMessageBox::warning(this,"Input Missing","Select input file to match OTP key size."); return; }
            QString saveKeyPath = QFileDialog::getSaveFileName(this,"Save OTP Key File","","Key Files (*.key)");
            if (saveKeyPath.isEmpty()) return;
            if (otpGenerateKeyFile(inputPath.toStdString(), saveKeyPath.toStdString())){
                QMessageBox::information(this,"Success","OTP key file generated."); keyFilePath=saveKeyPath;
                keyFileBtn->setText("Key: " + QFileInfo(saveKeyPath).fileName());
            } else { QMessageBox::critical(this,"Error","Failed to generate OTP key file."); }
        }
        else { // 3DES / DES / AES
            QString saveKeyPath = QFileDialog::getSaveFileName(this,"Save Key File","","Key Files (*.key)");
            if(saveKeyPath.isEmpty()) return;
            try {
                if (cipher == "AES-256 Image Scrambler") {
                    generate_aes_key_file(saveKeyPath.toStdString());  // AES uses 32-byte key
                } else {
                    generate_3des_key_file(saveKeyPath.toStdString());  // 3DES uses 24-byte key
                }
                QMessageBox::information(this,"Success","Key file generated."); keyFilePath=saveKeyPath;
                keyFileBtn->setText("Key: " + QFileInfo(saveKeyPath).fileName());
            } catch(const exception& e) { QMessageBox::critical(this,"Error",e.what()); }
        }


    }
    void onCipherChanged(const QString& cipherName) {
        keyInput->hide();
        keyFileWidget->hide();
        outputImageEdit->hide();
        outputFileBtn->hide();
        generateKeyBtn->hide();

        keyFileBtn->setText("Select Key File");
        keyFilePath.clear();

        if (cipherName == "Caesar Cipher") {
            keyInput->show();
        }
        else if (cipherName == "One-Time Pad") {
            keyFileWidget->show();
            generateKeyBtn->show();
        }
        else if (cipherName == "DES") {
            keyFileWidget->show();
            generateKeyBtn->show();
        }
        else if (cipherName == "3DES Image Scrambler") {
            keyFileWidget->show();
            generateKeyBtn->show();
            outputImageEdit->show();
            outputFileBtn->show();
        }
        else if (cipherName == "AES-256 Image Scrambler") {
            keyFileWidget->show();
            generateKeyBtn->show();
            outputImageEdit->show();
            outputFileBtn->show();
        }

    }

    void onRunCipher(bool encrypt) {
        QString inputPath = fileEdit->text();
        if (inputPath.isEmpty()) {
            QMessageBox::warning(this, "Warning", "Please select an input file.");
            return;
        }
        string inputStr = inputPath.toStdString();

        QString cipher = cipherBox->currentText();

        if (cipher == "Caesar Cipher") {
            bool ok;
            int key = keyInput->text().toInt(&ok);
            if (!ok || keyInput->text().isEmpty()) {
                QMessageBox::warning(this, "Invalid Key", "Please enter a valid integer key.");
                return;
            }
            caesarCipherFile(inputStr, key, encrypt);
        }
        else if (cipher == "One-Time Pad") {
            if (keyFilePath.isEmpty()) {
                QMessageBox::warning(this, "Missing Key File", "Please select a key file.");
                return;
            }
            oneTimePadFile(inputStr, keyFilePath.toStdString(), encrypt);
        }
        else if (cipher == "DES") {
            if (keyFilePath.isEmpty()) {
                QMessageBox::warning(this, "Missing Key File", "Please select a key file.");
                return;
            }
            desCipherFile(inputStr, keyFilePath.toStdString(), encrypt);
        }
        else if (cipher == "3DES Image Scrambler") {
            if (keyFilePath.isEmpty()) {
                QMessageBox::warning(this, "Missing Key File", "Please select a 3DES key file.");
                return;
            }
            QString outputPath = outputImageEdit->text();
            if (outputPath.isEmpty()) {
                QMessageBox::warning(this, "Missing Output File", "Please select an output image file.");
                return;
            }
            try {
                process_image(encrypt, inputStr, outputPath.toStdString(), keyFilePath.toStdString());
                QMessageBox::information(this, "Success", "Operation completed.");
            }
            catch (const exception& e) {
                QMessageBox::critical(this, "Error", e.what());
            }
        }
        else if (cipher == "AES-256 Image Scrambler") {
            if (keyFilePath.isEmpty()) {
                QMessageBox::warning(this, "Missing Key File", "Please select an AES key file.");
                return;
            }
            QString outputPath = outputImageEdit->text();
            if (outputPath.isEmpty()) {
                QMessageBox::warning(this, "Missing Output File", "Please select an output image file.");
                return;
            }
            try {
                process_aes_image(encrypt, inputStr, outputPath.toStdString(), keyFilePath.toStdString());
                QMessageBox::information(this, "Success", "Operation completed.");
            }
            catch (const exception& e) {
                QMessageBox::critical(this, "Error", e.what());
            }
        }

    }
};

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);
    CipherApp window;
    window.resize(600,350);
    window.show();
    return app.exec();
}

#include "main.moc"
