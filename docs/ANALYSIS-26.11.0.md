# KakaoTalk 26.11.0 하단 광고 영역 정적 분석

설치 앱을 실행하거나 변경하지 않고 26.11.0 빌드 2014 실행 파일의 복사본을 분석했다. Apple Silicon 정적 분석이며 로그인, 실제 화면, 서명 후 실행은 검증하지 않았다.

## 입력과 패치

- 번들 ID `com.kakao.KakaoTalkMac`, Team ID `L75WVXX68A`. `codesign --verify --deep --strict` 성공. 원본 전체 SHA-256은 복사 전후 동일하다.
- universal SHA-256 `dfabc8c2eb6a97ceb396667d5bbac4093f848f872c69d8f839e73eb423fa96f4`; arm64 SHA-256 `8a5937646c11c32d89c84c8322719fb9fe881db7bfb8c32a3c8f89695c2cc11a`.
- universal에는 x86_64와 arm64가 있으며 arm64 시작은 `0x2938000`, 크기는 `0x24bf460`이다. 아래 바이트는 파일 순서다.

| 가상 주소 | arm64 상대 오프셋 | universal 오프셋 | 원본 | 변경 |
| --- | --- | --- | --- | --- |
| `0x10122cd84` | `0x122cd84` | `0x3b64d84` | `d7 bd f9 97` | `00 00 80 52` |
| `0x10122cde0` | `0x122cde0` | `0x3b64de0` | `c0 bd f9 97` | `00 00 80 52` |
| `0x1014ce328` | `0x14ce328` | `0x3e06328` | `80 04 00 36` | `24 00 00 14` |

세 명령만 바꾼 서명 전 universal SHA-256은 `1ef114988670a401d3950cdf5990a6d8d7e5c7583231bfa9b23d78d608bd4bee`다. 파일 전체 비교에서 지정한 12바이트 범위 밖의 변경은 없고 실제로 달라진 바이트는 11개다. 공통 국가 판정 함수 `0x10109c4e0`도 그대로다. 이 후보는 원래 코드 서명이 무효화된 파일이다.

## 호출과 레이아웃 근거

ObjC 메타데이터에서 `_TtC9KakaoTalk20FSMainViewController`의 `updateAdvertise` 구현은 `0x10122ce48`이고, 이 구현은 `0x10122cd14`를 호출한다. 후자는 배너 갱신 함수 `0x1014ce2d0`를 호출하고 국가 판정 함수 `0x10109c4e0`를 두 번 직접 호출한다. 이 함수는 `properties`와 `isCountryISOKorea` selector를 호출한다.

첫 직접 호출의 결과를 반전해 `setHidden:`에 전달하고, 두 번째 결과로 `setConstant:`에 1 또는 0을 전달한다. 두 호출을 `mov w0, #0`으로 바꾼 복사본의 Ghidra 결과는 숨김 값 1과 제약 상수 0을 보여준다. 호출 자체가 생략되므로 원래 함수의 잠재적 부작용까지 없음을 보증하지는 못한다.

배너 함수는 `0x102012288 + 0x10`에 있는 포인터 `0x1020122d0`의 `+0x10`을 거쳐 thunk `0x1005a74d8`에서 동일 판정 함수로 분기한다. `0x1014ce328`의 `tbz`를 `b 0x1014ce3b8`로 바꾸면 판정 호출은 유지하면서 기존 숨김 경로를 택한다. 이 경로는 `setHidden:YES`, `setConstant:0`, 기존 뷰의 `removeFromSuperview`를 수행한다. 원래 표시 경로에는 높이 100 설정이 있다. 각 selector는 별도 ObjC stub과 selector reference를 해석해 확인했다.

## 도구와 한계

REA 6.5.0 stdio MCP의 `open_binary`로 복사한 arm64의 형식과 해시를 확인했다. `read_bytes`는 REA가 Ghidra 12.1.x와 JDK 25 이상을 요구하는데 해당 REA 실행 환경에서 12.2와 JDK 21이 선택되어 `provider_unavailable`로 실패했다. REA가 디컴파일한 것은 아니다.

Homebrew Ghidra 12.2의 macOS ARM64 네이티브 디컴파일러로 원본과 후보 arm64를 각각 Raw Binary, `AARCH64:LE:64:AppleSilicon`, base `0x100000000`으로 불러와 자동 분석 없이 네 함수를 디컴파일했다. 타입과 호출 규약은 완전히 복구되지 않았다. 독립 Capstone 명령 해석, Mach-O 세그먼트, ObjC 메타데이터 및 selector reference로 교차 검증했다. 복사본과 로그는 Git 제외 경로 `analysis/26.11.0/`에 있다. 네트워크 요청 차단이나 실제 앱 화면의 동작은 확인하지 않았다.
