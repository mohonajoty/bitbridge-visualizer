BitBridge : Smart Data Transmission and Reliability Simulator   (CSE 312)
=========================================================================

FILES
  1. bitbridge.c               - C program (console simulator, menu 0-19)
  2. bitbridge-visualizer.html - Animated visual simulator (double-click to open)
  3. README.txt                - This file

HOW TO RUN THE C PROGRAM
  Windows (MinGW / Code::Blocks / Dev-C++):
      gcc bitbridge.c -o bitbridge.exe
      bitbridge.exe
  Linux / macOS:
      gcc bitbridge.c -o bitbridge
      ./bitbridge
  (In Code::Blocks or Dev-C++: open bitbridge.c and press F9.)

HOW TO RUN THE VISUALIZER
  Double-click bitbridge-visualizer.html (works offline in Chrome/Edge/Firefox).

QUICK DEMO (C program)
  4 -> 0.003      set noise
  10              run simulation (sample message already loaded)
  11              compare noise levels
  12              frame and CRC demo
  14 -> 45        number to bits
  15 -> 8         burst errors (length 8)
  17              protocol race: Stop-and-Wait / Go-Back-N / Selective Repeat
  18              error detection: Parity / Checksum / CRC-16 / CRC-32
  19              Hamming(7,4) error correction
  0               exit

MENU
   1 Enter text            2 Enter binary          3 Load sample
   4 Noise probability     5 Payload size          6 Retry limit
   7 ACK/NAK loss          8 Verbose on/off        9 Random seed
  10 RUN SIMULATION       11 Noise comparison     12 CRC demo
  13 Show settings        14 Number to bits       15 Burst length
  16 Window and RTT       17 Protocol race        18 Detection comparison
  19 Hamming correction    0 Exit
