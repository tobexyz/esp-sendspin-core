#!/usr/bin/env python3
"""Makes test/flac_depth_vectors.inc: a 24 bit stereo FLAC made by ffmpeg and the 16 bit samples the decoder must give for it.
usage: gen_flac_depth_vectors.py   (needs ffmpeg)"""
import struct, subprocess, tempfile, os
d = tempfile.mkdtemp()
subprocess.check_call(['ffmpeg', '-loglevel', 'error', '-y', '-f', 'lavfi', '-i', 'aevalsrc=0.6*sin(2*PI*440*t)+0.2*sin(2*PI*3000*t)|0.5*sin(2*PI*997*t):s=44100:d=0.05',
                       '-f', 'lavfi', '-i', 'anoisesrc=d=0.05:a=0.15:r=44100:c=pink', '-filter_complex', '[0:a][1:a]amix=inputs=2:duration=first:normalize=0,pan=stereo|c0=c0|c1=c1',
                       '-c:a', 'flac', '-sample_fmt', 's32', '-bits_per_raw_sample', '24', d + '/d24.flac'])
subprocess.check_call(['ffmpeg', '-loglevel', 'error', '-y', '-i', d + '/d24.flac', '-f', 's32le', '-acodec', 'pcm_s32le', d + '/d24.raw'])
flac = open(d + '/d24.flac', 'rb').read()
raw = open(d + '/d24.raw', 'rb').read()
exp = bytearray()
for i in range(len(raw) // 4):
    v = struct.unpack_from('<i', raw, i * 4)[0] >> 8
    exp += struct.pack('<h', max(-32768, min(32767, (v + 128) >> 8)))
here = os.path.dirname(os.path.abspath(__file__))
with open(here + '/flac_depth_vectors.inc', 'w') as f:
    f.write('// 0.05 s of a stereo 24 bit FLAC (ffmpeg: two tones and pink noise) and what the decoder must give as 16 bit: the 24 bit samples of ffmpeg, rounded.\n// Made by test/gen_flac_depth_vectors.py.\n')
    f.write('static const char kFlac24Hex[] = "%s";\n' % flac.hex())
    f.write('static const char kFlac24As16Hex[] = "%s";\n' % bytes(exp).hex())
