import ftp_codes
print(ftp_codes.make_reply(230))
print(ftp_codes.make_reply(550, "myfile.txt not found"))
print(ftp_codes.exists(230), ftp_codes.exists(999))