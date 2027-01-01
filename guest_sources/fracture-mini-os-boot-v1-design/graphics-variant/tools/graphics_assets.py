#!/usr/bin/env python3
"""Original 320x200 display lists/font for the actual guest VGA renderer.
Build-time only. No screenshot, host emulator, file ingress, or guest payload.
"""
from pathlib import Path
ROOT=Path(__file__).resolve().parent.parent
# VGA DAC uses 6 bits per component. Convert original RGB consistently.
PALETTE=[
    (11,13,16),(19,22,26),(29,34,40),(52,61,68),(157,166,171),
    (235,240,237),(116,215,201),(230,190,108),(83,92,99),(230,114,109),(138,209,148),
]
# Original 5x7 bitmap glyphs, row masks. Blank unsupported characters.
FONT={
'A':(14,17,17,31,17,17,17),'B':(30,17,17,30,17,17,30),
'C':(14,17,16,16,16,17,14),'D':(30,17,17,17,17,17,30),
'E':(31,16,16,30,16,16,31),'F':(31,16,16,30,16,16,16),
'G':(14,17,16,23,17,17,15),'H':(17,17,17,31,17,17,17),
'I':(14,4,4,4,4,4,14),'J':(7,2,2,2,18,18,12),
'K':(17,18,20,24,20,18,17),'L':(16,16,16,16,16,16,31),
'M':(17,27,21,21,17,17,17),'N':(17,25,21,19,17,17,17),
'O':(14,17,17,17,17,17,14),'P':(30,17,17,30,16,16,16),
'Q':(14,17,17,17,21,18,13),'R':(30,17,17,30,20,18,17),
'S':(15,16,16,14,1,1,30),'T':(31,4,4,4,4,4,4),
'U':(17,17,17,17,17,17,14),'V':(17,17,17,17,17,10,4),
'W':(17,17,17,21,21,27,17),'X':(17,17,10,4,10,17,17),
'Y':(17,17,10,4,4,4,4),'Z':(31,1,2,4,8,16,31),
'0':(14,17,19,21,25,17,14),'1':(4,12,4,4,4,4,14),
'2':(14,17,1,2,4,8,31),'3':(30,1,1,14,1,1,30),
'4':(2,6,10,18,31,2,2),'5':(31,16,16,30,1,1,30),
'6':(14,16,16,30,17,17,14),'7':(31,1,2,4,8,8,8),
'8':(14,17,17,14,17,17,14),'9':(14,17,17,15,1,1,14),
' ': (0,0,0,0,0,0,0),'/':(1,2,2,4,8,8,16),
'-':(0,0,0,31,0,0,0),'.':(0,0,0,0,0,12,12),
':':(0,12,12,0,12,12,0),'[':(14,8,8,8,8,8,14),
']':(14,2,2,2,2,2,14),'?':(14,17,1,2,4,0,4),
'+':(0,4,4,31,4,4,0),'=':(0,0,31,0,31,0,0),
'>':(16,8,4,2,4,8,16),'!':(4,4,4,4,4,0,4),
}
pages={}
def page(name):
    global records
    records=[];pages[name]=records
def rect(x,y,w,h,color):
    assert 0<=x<320 and 0<=y<200 and 0<w<=320-x and 0<h<=200-y and 0<=color<len(PALETTE),(x,y,w,h,color)
    records.append((1,y*320+x,w,h,color))
def text(x,y,s,color=5):
    s=s.upper()
    assert all(c in FONT for c in s), s
    assert 0<=x<320 and 0<=y<=193 and 0<len(s)<=255 and x+len(s)*6-1<=320 and 0<=color<len(PALETTE),(x,y,s,color)
    records.append((2,y*320+x,color,s))
def card(x,y,w,h):
    rect(x,y,w,h,3);rect(x+1,y+1,w-2,h-2,1)
def badge(x,y,w,h,color):
    rect(x,y,w,h,2);rect(x,y,2,h,color)
def line(y): rect(84,y,229,1,3)
page('common_bg')
rect(0,0,320,200,0);rect(0,0,320,23,1);rect(0,23,75,156,1);rect(75,23,1,156,3)
rect(0,179,320,21,1);rect(0,178,320,1,3);rect(0,22,320,1,3)
# Original broken diamond logo; purely decorative.
rect(8,6,3,11,6);rect(11,4,5,3,6);rect(16,6,3,8,6);rect(12,15,5,3,6)
rect(13,7,2,5,0);rect(11,11,3,2,0);rect(15,12,2,4,0)
badge(244,4,68,15,6)
for i in range(4):
    page(f'active{i+1}')
    y=34+i*24;rect(4,y,67,20,2);rect(4,y,2,20,6)
page('common_text')
text(25,8,'FRACTURE / LAB');text(250,8,'GUEST MODE',6)
text(8,27,'WORKSPACE',4)
for i,label in enumerate(['1 HOME','2 FIXTURE','3 EVENTS','4 ABOUT']):
    text(10,41+i*24,label)
text(10,139,'READ ONLY',4);text(10,151,'NO WIN32',7)
text(10,163,'NO HOST',4)
text(7,183,'1-4: PAGE  G: GRAPHICS  T: TEXT  Q: HALT',5)
text(7,192,'FIXTURE ONLY / NO WIN32 COMPATIBILITY',4)
page('overview')
text(84,29,'OVERVIEW',6);text(84,40,'LOCAL GUEST / FIXTURE ONLY',4)
card(84,53,110,39);card(200,53,112,39)
text(91,59,'SESSION',4);text(91,71,'BOOTED',6);text(91,82,'BIOS X86',4)
text(207,59,'INPUT POLICY',4);text(207,71,'EMBEDDED',6);text(207,82,'HOST BLOCKED',4)
card(84,98,228,49)
text(91,104,'TOOLS',4)
text(91,116,'2',6);text(103,116,'INSPECT EMBEDDED FIXTURE')
text(91,130,'3',6);text(103,130,'VIEW REAL GUEST EVENTS')
line(152);text(84,157,'NO EXTERNAL EXECUTABLE LOADER',7)
text(84,168,'BOOT DOES NOT PROVE ISOLATION',4)
page('fixture')
text(84,29,'FIXTURE',6);text(84,40,'IMMUTABLE EMBEDDED DATA',4)
card(84,53,228,45)
text(91,59,'LAB-FIXTURE-0001.TXT',5)
text(91,70,'16 ASCII BYTES / READ ONLY',4)
# The guest draws 16 real fixture bytes at x94,y81 after this table.
card(84,104,228,45)
text(91,110,'ADDITIVE CHECKSUM',4)
text(91,121,'EXPECTED: 0X0411',5)
line(154);text(84,159,'NO FILE TRANSFER / NO EXECUTION',7)
text(84,169,'PRESS 2 TO REPEAT CHECK',4)
page('fixture_ok')
text(91,134,'MATCH - INTEGRITY CHECK ONLY',10)
page('fixture_bad')
text(91,134,'FAILED - NO SECURITY VERDICT',9)
page('log')
text(84,29,'EVENT JOURNAL',6);text(84,40,'LAST 9 OBSERVED GUEST ACTIONS',4)
card(84,51,228,107)
# Actual log entries, 9 rows: x91 y55..143, max 36 glyphs.
for i in range(1,9): rect(90,52+i*11,216,1,3)
text(84,169,'NO HOST OR MALWARE EVENTS',7)
page('log_truncated')
text(84,159,'EARLIER EVENTS OMITTED',7)
page('log_invalid')
text(84,159,'INVALID LOCAL JOURNAL',9)
page('about')
text(84,29,'SYSTEM LIMITS',6);text(84,40,'ORIGINAL BIOS X86 16-BIT GUEST',4)
card(84,53,228,42);text(91,58,'EXECUTION',6)
text(91,70,'NOT WINDOWS / NO WIN32')
text(91,81,'IMMUTABLE FIXTURE ONLY')
card(84,101,228,42);text(91,106,'BOUNDARIES',6)
text(91,118,'NO HOST FOLDERS OR NETWORK API')
text(91,129,'BIOS DISPLAY AND KEYBOARD ONLY')
line(150);text(84,157,'GUEST ACTIONS ARE NOT MALWARE',7)
text(84,168,'BOOT DOES NOT PROVE ISOLATION',4)
page('halt')
rect(0,0,320,200,0);card(24,39,272,121)
text(36,51,'FRACTURE / LAB',6)
rect(36,65,248,1,3)
text(36,77,'SESSION HALTED',7)
text(36,93,'LOCAL LOG AND STATUS CLEARED')
text(36,105,'CLOSE THE EMULATOR TO RELEASE VM',4)
text(36,119,'NO PHYSICAL MEMORY ERASE PROOF',7)
text(36,131,'NO HOST ISOLATION CERTIFICATE',4)
# Assemble.
out=['/* Generated by graphics_assets.py. All positions and glyphs validated. */','gfx_palette:']
for p in PALETTE: out.append('.byte '+','.join(str(round(c*63/255)) for c in p))
out.append('gfx_font:')
for i in range(32,91): out.append('.byte '+','.join(str(x) for x in FONT.get(chr(i),FONT['?'])))
for name,records in pages.items():
    out.append('gfx_'+name+':')
    for item in records:
        if item[0]==1:
            _,o,w,h,c=item
            out+=['.byte 1',f'.word {o},{w},{h}',f'.byte {c}']
        else:
            _,o,c,s=item
            out+=['.byte 2',f'.word {o}',f'.byte {c},{len(s)}','.byte '+','.join(str(ord(ch)) for ch in s)]
    out.append('.byte 0')
(ROOT/'build'/'graphics.inc').write_text('\n'.join(out)+'\n',encoding='ascii')
print('Validated original 320x200 display lists and 5x7 font:', len(pages), 'tables.')
