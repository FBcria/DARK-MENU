# Bảng offset mới — DARK (sourcesOB53) cho IPA com.garena.ffvn

Build game: UnityFramework (arm64) đi kèm IPA bạn gửi.
Mọi offset dưới đây là RVA trong **UnityFramework** (đúng kiểu `getRealOffset()` đang dùng).

## Hàm (Helper/Hooks.h)

| Chức năng | Offset cũ | Offset mới | Hàm thật trong build mới |
|---|---|---|---|
| GetHp (máu hiện tại) | 0x4A8478C | **0x56AC0C0** | COW.GamePlay.Player::get_CurHP |
| Curent_Match | 0x4E355B0 | **0x591D354** | COW.GameFacade::CurrentMatch |
| GetLocalPlayer | 0x28FC854 | **0x591B0E4** | COW.GameFacade::GetLocalPlayerOrObServer |
| GetHeadPositions | 0x4AA1A28 | **0x56CC244** | Player::GetHeadTF |
| get_position | 0x8552BAC | **0x8D6DE18** | UnityEngine.Transform::get_position |
| Component_GetTransform | 0x854060C | **0x8D5B858** | UnityEngine.Component::get_transform |
| get_camera | 0x84E7148 | **0x8D00CE0** | UnityEngine.Camera::get_main |
| WorldToViewpoint | 0x84E6AC8 | **0x8D002EC** | Camera::WorldToViewportPoint(Vector3, eye) |
| get_isVisible | 0x4A20AF4 | **0x563CA08** | Player::IsVisible |
| get_isLocalTeam | 0x4A38D90 | **0x591E070** | GameFacade::IsLocalTeammate(player) |
| get_IsDieing | 0x4A02EA8 | **0x561E064** | Player::get_IsDieing |
| get_MaxHP | 0x4A8489C | **0x5614A0C** | Player::get_MaxHP |
| GetForward | 0x85534CC | **0x8D6E810** | Transform::get_forward |
| set_aim | 0x4A1C91C | **0x563887C** | Player::SetAimRotation(Quaternion, bool) |
| get_IsSighting | 0x4A0FF18 | **0x562B580** | Player::get_IsSighting |
| get_IsFiring | 0x4A05634 | **0x56219EC** | Player::IsFiring |
| name | 0x4A16D38 | **0x563280C** | Player::get_NickName |
| _newHipMods | 0x4AA1BD8 | **0x56CC3F4** | Player::GetHipTF |
| _GetLeftAnkleTF | 0x4AA2028 | **0x56CC844** | Player::GetLeftAnkleTF |
| _GetRightAnkleTF | 0x4AA2134 | **0x56CC950** | Player::GetRightAnkleTF |
| _GetLeftToeTF | 0x4AA2240 | **0x56CCA5C** | Player::GetLeftToeTF |
| _GetRightToeTF | 0x4AA234C | **0x56CCB7C** | Player::GetRightToeTF |
| _getLeftHandTF | 0x4A1B9B4 | **0x5637814** | Player::get_LeftHandTF |
| _getRightHandTF | 0x4A1BAB8 | **0x5637918** | Player::get_RightHandTF |
| _getLeftForeArmTF | 0x4A1BBBC | **0x5637A1C** | Player::get_LeftForeArmTF |
| _getRightForeArmTF | 0x4A1BCC0 | **0x5637B20** | Player::get_RightForeArmTF |
| SwapWeapon | 0x4D2D250 | **0x56B67AC** | Player::SwapWeapon(enum, bool) |
| Transform INTERNAL GetPosition | 0x8552C10 | **0x8D6DE7C** | Transform::get_position_Injected |
| Transform INTERNAL SetPosition | 0x8552CE8 | **0x8D6DF54** | Transform::set_position_Injected |
| Player GetHeadCollider | 0x4A1A9D4 | **0x5636838** | Player::get_HeadCollider |
| Physics.Raycast (visibility) | 0x5580870 | **0x8DE6C08** | Physics::Raycast(origin, dir, out hit, dist, mask) |

## Field offset

| Dùng ở đâu | Cũ | Mới | Ghi chú |
|---|---|---|---|
| `player + ?` → camera transform (CameraMain) | 0x390 | **0x3E8** | field `MainCameraTransform` (UnityEngine.Transform). 0x390 ở build mới là 1 GameObject, dùng sẽ sai. |
| `match + ?` → dictionary player | 0x148 | **0x148** | vẫn đúng: field `Dictionary<byte, Player>` (giữ nguyên). |
| `local_player + ?` → PlayerAttributes | 0x708 | 0x708 | đoạn code này chỉ null-check rồi bỏ, không ảnh hưởng. |

## Thay đổi code kèm theo (bắt buộc, không chỉ đổi số)

1. `set_aim` build mới cần thêm tham số `bool` → đã đổi thành `set_aim(player, quat, true)`.
2. `SwapWeapon` dùng overload `(enum, bool)` (0x56B67AC), không dùng overload 3 tham số.
3. `Transform_INTERNAL_SetPosition` build mới là `set_position_Injected(Transform*, Vector3*)` → truyền con trỏ thay vì struct by value (Vvector3 có destructor nên ABI cũ sẽ sai).
4. `isVisible()` viết lại bằng `Physics.Raycast(origin, dir, out hit, distance, 0)` vì build mới không còn hàm raycast 4 tham số kiểu cũ.
5. `GameFacade::IsLocalTeammate` là hàm static nhận 1 Player → dùng thay cho `get_isLocalTeam`.
6. 2 hook Ghost (0x105C0DC8C) và Guest (0x44C752C) đã **tắt** vì offset cũ không còn đúng, hook bừa sẽ crash app.

## Build

```bash
./build-linux.sh      # ra DARK.dylib (arm64)
python3 inject.py <game.ipa> [bundle_id] [tên] [tên_ra]
```
