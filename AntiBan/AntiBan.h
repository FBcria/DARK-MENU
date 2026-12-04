//
//  AntiBan.h
//  DARK — lop chong quet / chong ban cho Free Fire VN
//
//  Goi AntiBanInstall() cang som cang tot (constructor cua dylib).
//  Sau khi cai, moi thu trong AntiBan.mm tu chay nen.
//

#import <Foundation/Foundation.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Cai toan bo hook. Goi nhieu lan cung chi cai 1 lan.
void AntiBanInstall(void);

/// Bat / tat o muc runtime (tat = moi hook tra ve ham goc, khong chan gi).
void AntiBanSetEnabled(BOOL on);
BOOL AntiBanIsEnabled(void);

/// So ham da interpose duoc + so o GOT da vá (de hien thi trong menu).
int AntiBanHookCount(void);
int AntiBanPatchCount(void);

/// Chuoi ngan de in trong menu, vd: "ON · 24 hooks · 6 patches"
NSString *AntiBanStatusText(void);

#ifdef __cplusplus
}
#endif
