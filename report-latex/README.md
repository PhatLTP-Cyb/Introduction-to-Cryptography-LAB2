# Khung báo cáo LaTeX - Lab 02: Ứng dụng chia sẻ ghi chú bảo mật

Lấy từ khung báo cáo Lab 01 (`LAB01/report-latex`): cùng `preamble.tex`, bìa, logo, cách chia mỗi mục một tệp và quy ước thẻ `TODO`. Đổi sáu mục cho khớp đề Lab 02 mục 2.2.

---

## 1. Phân công người viết từng mục

Theo `PhanCongCongViec.md` (mục 6) và đề mục 2.2. Bản nháp, chưa chốt.

| Tệp phần nội dung | Mục theo đề 2.2 | Người phụ trách (?) | Ghi chú |
|---|---|---|---|
| `sections/00-bia-nhom.tex` | Bìa, thông tin nhóm, bảng đóng góp | Toàn nhóm | Bắt buộc bảng % đóng góp |
| `sections/01-tong-quan.tex` | 1. Tổng quan ứng dụng | Võ Văn Cường (đề xuất) | Cách chạy từ mã nguồn, chức năng, tính năng nâng cao |
| `sections/02-thiet-ke-kien-truc.tex` | 2. Thiết kế và kiến trúc | Lê Tấn Phát | Sơ đồ kiến trúc, sơ đồ luồng, tên và phiên bản thư viện |
| `sections/03-chi-tiet-cai-dat.tex` | 3. Chi tiết cài đặt | Trần Hoàng Nhi (đề xuất) | Lý do chọn, tối ưu (nếu có) kèm số đo thật |
| `sections/04-thach-thuc-giai-phap.tex` | 4. Thách thức và giải pháp | Võ Văn Cường (đề xuất) | Ghi dần trong lúc làm |
| `sections/05-kiem-thu.tex` | 5. Kiểm thử | Tô Tuệ Nghi (đề xuất) | Bốn nhóm theo đề 2.1; số liệu từ lần chạy thật |
| `sections/06-cai-tien-tuong-lai.tex` | 6. Cải tiến tương lai | Tô Tuệ Nghi (đề xuất) | |

---

## 2. Quy ước viết bài và định dạng

1. **Không chèn mã nguồn vào báo cáo** (đề 2.2 yêu cầu). Dùng bảng, sơ đồ TikZ và lời văn. Không dùng môi trường `lstlisting` cho mã của chương trình.
2. **Phải có sơ đồ thiết kế và sơ đồ luồng.** Mục 2 đã có hai sơ đồ nháp bằng TikZ; sửa cho khớp thiết kế cuối.
3. **Phải ghi tên và phiên bản mọi thư viện và công cụ** (mục 2, Bảng thư viện). Đối chiếu với `Cargo.lock`.
4. **Chỉ ghi số liệu thật:** mọi số đo, số test, đầu ra console lấy từ lần chạy thật; ghi commit, máy, ngày chạy.
5. **Thẻ `\todo{Tên}{việc}`:** hiện **màu đỏ** trong PDF, để không sót khi nộp. Mở tệp thuộc phần mình, tìm `\todo{` và `% TODO(<Tên>)` để viết. Trước khi nộp:
   ```powershell
   Select-String -Path sections\*.tex -Pattern 'todo\{'
   ```
   Kết quả phải rỗng, và PDF không còn chữ đỏ `[TODO...]`.
6. **Hình ảnh:** đặt `.png` hoặc `.pdf` vào `figures/`, chèn bằng `\includegraphics` trong môi trường `figure` có `\caption` và `\label`.
7. **Trích dẫn:** thêm nguồn vào `references.bib` rồi `\cite{khoa}`. Mọi câu lấy từ nguồn ngoài (RFC, chuẩn, sách, bài báo) phải có `\cite`. Chưa có khóa thì báo người điều phối báo cáo thêm, không tự sửa `references.bib`. Không ghi số mục hay số trang của nguồn khi chưa mở nguồn để kiểm.
8. **Dòng `% KIEM CHUNG`:** chỗ phải đối chiếu lại với nguồn hoặc kết quả chạy thật trước khi nộp.

---

## 3. Hướng dẫn biên dịch sang PDF trên Windows

### Cách 1: `pdflatex` và `bibtex` (phương án chính)

```powershell
cd report-latex
pdflatex main.tex
bibtex main
pdflatex main.tex
pdflatex main.tex
```

Cần dịch ít nhất hai lần `pdflatex` sau `bibtex` để mục lục, tham chiếu và khung viền bìa (`remember picture`) đúng.

### Cách 2: Overleaf (dự phòng)

Tải toàn bộ thư mục `report-latex/` lên Overleaf, chọn trình dịch `pdfLaTeX`.

---

## 4. Xuất PDF nộp bài

```powershell
Copy-Item main.pdf -Destination ..\project_02_report\BaoCao_Lab02_Nhom15.pdf
```

Tệp PDF này được kiểm tra chéo rồi đóng gói vào tệp zip nộp bài. `main.pdf` và các tệp phụ (`.aux`, `.log`...) không đưa vào Git.
