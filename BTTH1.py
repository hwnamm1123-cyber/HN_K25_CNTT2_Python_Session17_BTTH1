raw_logs = []
processed_logs = []

def clean_and_load_logs(raw_input_string):
    global raw_logs
    delete_table = str.maketrans("", "", "!@#$")
    cleaned_string = raw_input_string.translate(delete_table)
    
    log_list = [log.strip() for log in cleaned_string.split(";") if log.strip()]
    
    raw_logs = log_list
    print(f"Đã làm sạch và lưu {len(log_list)} dòng log vào hệ thống.")

def filter_warning_logs():
    global processed_logs
    processed_logs = [log for log in raw_logs if "error" in log.lower() or "critical" in log.lower()]
    
    print(f"Tìm thấy {len(processed_logs)} cảnh báo nguy hiểm:")
    for log in processed_logs:
        print(f"- {log}")

def mask_ip_addresses(logs_to_mask):
    masked_list = []
    
    for log in logs_to_mask:
        words = log.split()
        masked_words = []
        
        for word in words:
            if word.count(".") == 3:
                ip_parts = word.split(".")
                if len(ip_parts) == 4 and all(part.isdigit() for part in ip_parts):
                    ip_parts[2] = "*"
                    ip_parts[3] = "*"
                    word = ".".join(ip_parts)
            masked_words.append(word)
            
        masked_log = " ".join(masked_words)
        masked_list.append(masked_log)
        
    return masked_list

while True:
    print("\n============= SECURITY LOG ANALYZER =============")
    print("1. Nhập và làm sạch dữ liệu Log thô")
    print("2. Lọc các Log cảnh báo mức độ cao (ERROR/CRITICAL)")
    print("3. Mã hóa địa chỉ IP (Masking)")
    print("4. Đóng hệ thống")
    
    choice = input("Chọn chức năng (1-4): ").strip()
    
    match choice:
        case "1":
            print("--- NẠP DỮ LIỆU ---")
            user_input = input("Nhập chuỗi log thô (cách nhau bởi dấu ;): ").strip()
            if not user_input:
                print("Dữ liệu nhập vào không được để trống!")
                continue
            clean_and_load_logs(user_input)
            
        case "2":
            print("--- LỌC CẢNH BÁO ---")
            if not raw_logs:
                print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1")
                continue
            filter_warning_logs()
            
        case "3":
            print("--- MÃ HÓA IP ---")
            if not raw_logs:
                print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1")
                continue
            if not processed_logs:
                print("Không có log nguy hiểm nào được tìm thấy để mã hóa IP. Hãy chạy chức năng 2 trước!")
                continue
                
            safe_reports = mask_ip_addresses(processed_logs)
            print("Báo cáo log an toàn:")
            for index, log in enumerate(safe_reports, start=1):
                print(f"{index}. {log}")
                
        case "4":
            print("Hệ thống đang đóng. Tạm biệt!")
            break
            
        case _:
            print("Lựa chọn không hợp lệ, vui lòng chọn lại từ 1 đến 4!")