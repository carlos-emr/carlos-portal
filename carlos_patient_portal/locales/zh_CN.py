# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 CARLOS Contributors. All Rights Reserved.
#
# This program is free software: you can redistribute it and/or modify it under the terms of the
# GNU Affero General Public License as published by the Free Software Foundation, either version 3
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without
# even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
# Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License along with this program.
# If not, see <https://www.gnu.org/licenses/>.

"""Simplified Chinese (zh-CN, 简体中文) text for the patient portal.

Translate keys from `locales/en.py`, keeping each `{placeholder}` exactly; a key left out falls
back to English (`i18n.portal_text`). Once every key is in, list this locale as complete in
tests/test_i18n_catalog.py so the parity test keeps it complete.

Chinese conventions, shared with myCarlos so a patient meets the same words in both:
- full-width punctuation in sentences (，。：（）); ASCII digits, codes, addresses and placeholders;
- one plural form: counted text uses the `_other` key only;
- terms already chosen in myCarlos:
  诊所门户网站 (clinic portal),
  关联码 (linking code),
  验证码 (emailed code),
  批准 (approve),
  「安全」 (Security);
- zh-CN and zh-TW are separate translations, not a character conversion: Taiwan wording differs
  (帳戶, 資訊, 設定 rather than 账户, 信息, 设置).
"""

TEXT: dict[str, str] = {
    "account": "账户",
    "account_change_error": "无法完成账户更改。",
    "account_current_password_wrong": "请检查您的当前密码，然后重试。",
    "account_password_mismatch": "两次输入的新密码不一致。请在两个输入框中输入相同的新密码。",
    "account_password_too_short": "新密码太短。请至少使用 {min_length} 个字符。",
    "account_password_too_long": "新密码太长。请使用不超过 {max_length} 个字符。",
    "account_password_too_common": "新密码太常见或容易被猜到。使用几个互不相关的词是不错的选择。",
    "account_password_account_information": (
        "新密码包含您的账户或诊所信息，例如用户名或电子邮件地址。请选择不含这些信息的密码。"
    ),
    "account_help": "账户帮助",
    "account_status_contact_notice_failed": (
        "门户网站联系方式已更新，但无法发送确认邮件。如果您没有预期此更改，请联系诊所。"
    ),
    "account_status_contact_updated": (
        "门户网站联系方式已更新。诊所工作人员将核对 CARLOS 中相应的患者信息。"
    ),
    "account_status_contact_confirmation_required": (
        "请确认新的电子邮件地址，并输入发送至新电话号码的验证码。在两者都确认之前，"
        "您当前的联系方式仍然有效。"
    ),
    "account_status_email_confirmation_required": (
        "请查看新电子邮件地址中的确认链接。在您使用该链接之前，"
        "您当前的地址仍会继续接收验证码和密码重置链接。"
    ),
    "account_status_email_confirmation_notice_failed": (
        "无法向新地址发送确认邮件。您的联系方式未更改。请重试，或联系诊所。"
    ),
    "account_status_phone_confirmation_required": (
        "请输入发送至新电话号码的验证码。在确认之前，您当前的电话号码仍然有效。"
    ),
    "account_status_phone_confirmation_invalid": "电话验证码无效或已过期。请重新获取验证码后再试。",
    "account_status_phone_confirmation_notice_failed": (
        "无法向新电话号码发送验证码。您的联系方式未更改。请重试，或联系诊所。"
    ),
    "account_status_phone_confirmation_rate_limited": "电话验证码刚刚已发送。请稍候再重新获取。",
    "account_status_mfa_updated": "两步验证设置已更新。",
    "account_status_no_change": "账户没有任何更改。",
    "account_status_password_updated": "密码已更新。",
    "all_providers": "所有医疗人员",
    "activate_account": "激活账户",
    "activation_details": "请输入诊所提供的邀请信息，并创建您的门户网站登录信息。",
    "activation_date_of_birth_invalid": "请检查出生日期：输入真实的日期，例如 1985年6月15日。",
    "activation_error": "无法验证激活信息。",
    "activation_password_rejected": (
        "请选择其他密码：至少 12 "
        "个字符，避免常见单词或规律，且不要包含您的用户名、电子邮件、出生日期或健康卡号。"
    ),
    "activation_reenter_password": "您的其他输入内容已保留：请重新输入密码。",
    "activation_heading": "激活您的账户",
    "activation_rate_limited": "激活尝试次数过多。请稍候再试。",
    "activation_success": "您的门户网站账户已准备就绪。",
    "activation_success_heading": "账户已激活",
    "back_to_sign_in": "返回登录",
    "booking_prompt_contact": "如需预约，请联系 {clinic_name}。",
    "booking_prompt_contact_phone": "如需预约，请致电 {clinic_name}：{phone}。",
    "booking_prompt_no_online_booking": "无法在此门户网站预约。",
    "booking_prompt_suggested_by": "{provider} 建议您进行此次预约。",
    "booking_prompt_suggested_by_clinic": "您的诊所建议您进行此次预约。",
    "booking_prompt_title_annual_exam": "预约年度体检",
    "booking_prompt_title_follow_up": "预约复诊",
    "payment_request_amount": "应付金额",
    "payment_request_contact": "请联系{clinic_name}商定付款事宜。",
    "payment_request_due": "到期日：{due}",
    "payment_request_how_to_pay": "付款方式",
    "payment_request_includes_tax": "含税 {tax}",
    "payment_request_no_online": "您无法在本网站付款。诊所记录您的付款后，会将此请求标记为已付款。",
    "payment_request_status_open": "已请求付款",
    "payment_request_status_paid": "已收到付款，谢谢。",
    "payment_request_form_or_note_title": "需要为表格或证明付款",
    "payment_request_missed_appointment_title": "需要为错过的预约付款",
    "payment_request_other_title": "您的诊所请求付款",
    "payment_request_uninsured_service_title": "需要为不在保险范围内的服务付款",
    "booking_prompt_title_lab_review": "预约查看化验结果",
    "booking_prompt_urgency_as_soon_as_possible": "请尽快预约。",
    "booking_prompt_urgency_routine": "请选择方便的时间预约。",
    "booking_prompt_urgency_soon": "请在接下来几周内预约。",
    "booking_booked": "已预约 {date} {time}。",
    "booking_choice_error": "无法选择该时间。请查看下方信息后重试。",
    "booking_choice_pending": "我们正在与诊所确认您的时间。",
    "booking_choice_pending_overdue": "诊所将确认您的时间。如情况紧急，请致电诊所。",
    "booking_choice_pending_overdue_phone": "诊所将确认您的时间。如情况紧急，请致电诊所：{phone}。",
    "booking_choice_expired": "该时间在诊所确认之前已过。请另选一个时间。",
    "booking_choice_expired_contact": "该时间在诊所确认之前已过。请联系诊所。",
    "booking_choose": "选择此时间",
    "booking_decline": "这些时间都不合适",
    "booking_month_1": "1月",
    "booking_month_2": "2月",
    "booking_month_3": "3月",
    "booking_month_4": "4月",
    "booking_month_5": "5月",
    "booking_month_6": "6月",
    "booking_month_7": "7月",
    "booking_month_8": "8月",
    "booking_month_9": "9月",
    "booking_month_10": "10月",
    "booking_month_11": "11月",
    "booking_month_12": "12月",
    "booking_offer_intro": "诊所提供了以下时间。请选择一个，诊所随后会进行确认。",
    "booking_slot_date": "{month}{day}日 {weekday}",
    "booking_slot_detail_separator": " · ",
    "booking_slot_duration_other": "{minutes} 分钟",
    "booking_slot_taken": "该时间刚刚被预约。请另选一个时间。",
    "booking_slot_taken_contact": "该时间刚刚被预约。请联系诊所。",
    "booking_slot_time": "{hour:02d}:{minute:02d}",
    "booking_slot_when": "{date} {time}",
    "booking_slots_legend": "可选时间",
    "booking_visit_mode_in_person": "到诊所就诊",
    "booking_visit_mode_phone": "电话就诊",
    "booking_visit_mode_video": "视频就诊",
    "booking_weekday_0": "星期一",
    "booking_weekday_1": "星期二",
    "booking_weekday_2": "星期三",
    "booking_weekday_3": "星期四",
    "booking_weekday_4": "星期五",
    "booking_weekday_5": "星期六",
    "booking_weekday_6": "星期日",
    "email_change_confirm": "确认电子邮件地址",
    "email_change_complete_error": "此确认链接已失效。请在您的账户页面重新申请更改。",
    "email_change_complete_heading": "确认您的新电子邮件地址",
    "email_change_complete_intro": (
        "请确认您的新电子邮件地址。如果您还提供了新的电话号码，"
        "请在门户网站确认该号码，以完成联系方式更改。"
    ),
    "email_change_success": "您的电子邮件地址已更新。诊所工作人员将核对 CARLOS 中相应的病历信息。",
    "email_change_success_heading": "电子邮件地址已确认",
    "email_change_phone_confirmation_pending": (
        "您的新电子邮件地址已确认。请登录并输入发送至新电话号码的验证码，以完成联系方式更改。"
    ),
    "change_password": "更改密码",
    "clinic": "诊所",
    "clinic_help": "诊所帮助",
    "clinic_help_message": "如果您无法访问账户或无法使用验证方式，请联系诊所。",
    "contact_info": "联系信息",
    "contact_change_notice_failed": (
        "您的联系信息已更新，并且您已退出登录，但无法发送安全通知。如果此更改不是您本人所做，"
        "请联系诊所。"
    ),
    "contact_change_success": (
        "您的联系信息已更新。为了安全起见，您已退出登录；请使用更新后的验证方式重新登录。诊所工作人"
        "员将核对 CARLOS 中相应的病历信息。"
    ),
    "contact_change_success_heading": "联系信息已更新",
    "contact_email": "电子邮件",
    "contact_hours": "营业时间",
    "contact_phone": "电话",
    "contact_the_clinic": "联系诊所",
    "contact_website": "网站",
    "copy": "复制",
    "copy_failed": "请手动选择并复制",
    "copied": "已复制",
    "current_password": "当前密码",
    "dashboard": "主页",
    "dashboard_account_description": "管理您的密码和联系信息。",
    "dashboard_documents_description": "文档功能可能在未来版本中提供。",
    "dashboard_email_passwords_description": "获取诊所发送的加密文档的密码。",
    "dashboard_greeting": "患者门户网站",
    "dashboard_help_description": "查找诊所和账户支持信息。",
    "dashboard_messages_description": "来自诊所的请求，例如预约提醒。",
    "dashboard_preferences_description": "选择门户网站的外观和语言。",
    "date_from": "开始日期",
    "date_format_error": "请输入有效的开始日期和结束日期。",
    "filter_error": "请输入有效的筛选条件。",
    "date_range_error": "开始日期不能晚于结束日期。",
    "date_of_birth": "出生日期",
    "date_of_birth_day": "日",
    "date_of_birth_hint": "例如：1985年6月15日。",
    "date_of_birth_month": "月",
    "date_of_birth_month_1": "1月",
    "date_of_birth_month_2": "2月",
    "date_of_birth_month_3": "3月",
    "date_of_birth_month_4": "4月",
    "date_of_birth_month_5": "5月",
    "date_of_birth_month_6": "6月",
    "date_of_birth_month_7": "7月",
    "date_of_birth_month_8": "8月",
    "date_of_birth_month_9": "9月",
    "date_of_birth_month_10": "10月",
    "date_of_birth_month_11": "11月",
    "date_of_birth_month_12": "12月",
    "date_of_birth_month_choose": "请选择月份",
    "date_of_birth_year": "年",
    "date_to": "结束日期",
    "documents": "文档",
    "documents_link_mycarlos": "请关联 myCarlos，以便在您的设备上接收文档。",
    "documents_nothing_waiting": "没有待接收的内容。",
    "documents_waiting_other": "有 {count} 份文档正在等您。请打开 myCarlos 接收。",
    "email": "电子邮件",
    "email_codes_rate": "电子邮件验证码每分钟最多可重新发送一次。",
    "email_password": "文档密码",
    "email_password_page_indicator": "第 {page} 页，共 {total_pages} 页",
    "email_password_pages": "文档密码页面",
    "email_passwords": "文档密码",
    "email_passwords_region": "文档密码",
    "forgot_username_password": "忘记用户名或密码？",
    "forgot_username_help": "如果您不知道自己的用户名，请联系诊所。",
    "filters": "筛选条件",
    "future": "未来功能",
    "health_card_number": "健康卡号（HCN/HIN）",
    "help": "帮助",
    "hide_password": "隐藏密码",
    "incorrect_mfa_code": "验证码未被接受。请重试或重新获取验证码。",
    "incorrect_username_or_password": "用户名或密码不正确",
    "invite_code": "邀请码",
    "language_aria_label": "语言",
    "skip_to_content": "跳到主要内容",
    "logo_alt": "CARLOS",
    "logout": "退出登录",
    "message_back": "返回消息列表",
    "message_new": "新",
    "message_not_found": "该消息已不可用。",
    "message_sent_at": "发送于 {sent_at}",
    "messages": "消息",
    "messages_empty": "您没有来自诊所的消息。",
    "messages_filter_action": "待处理",
    "messages_filter_all": "全部",
    "messages_filter_bookings": "预约",
    "messages_filter_payments": "付款",
    "messages_filter_unread": "未读",
    "messages_filtered_empty": "没有符合此筛选条件的消息。",
    "messages_filters": "筛选消息",
    "messages_kind_payment": "付款请求",
    "messages_kind_prompt": "预约",
    "messages_page_indicator": "第 {page} 页，共 {total_pages} 页",
    "messages_pages": "消息页面",
    "messages_search": "搜索消息",
    "messages_search_clear": "清除搜索",
    "messages_search_count_other": "{count} 条消息符合您的搜索。",
    "messages_search_empty": "没有符合您搜索的消息。",
    "messages_search_too_short": "请至少输入 2 个字符再搜索。",
    "messages_new_count_other": "{count} 条新消息",
    "mfa": "两步验证",
    "mfa_code": "登录验证码",
    "mfa_code_sent_email": "验证码已通过电子邮件发送至 {destination}。",
    "mfa_code_sent_email_unmasked": "验证码已发送至您的电子邮件地址。",
    "mfa_code_sent_sms": "验证码已通过短信发送至 {destination}。",
    "mfa_code_sent_sms_unmasked": "验证码已发送至您的手机号码。",
    "mfa_delivery_unavailable": "该发送方式不可用。",
    "mfa_email": "电子邮件",
    "mfa_heading": "登录验证码",
    "mfa_help_message": "如果您无法收到或使用验证码，请联系 {clinic_name}。",
    "mfa_new_code_sent_email": "新的验证码已通过电子邮件发送。",
    "mfa_new_code_sent_sms": "新的验证码已通过短信发送。",
    "mfa_resumed_notice": "{time} 发送的登录验证码仍然有效。请在下方输入。未发送新的验证码。",
    "mfa_rate_limited_other": "验证码刚刚已发送。请在 {seconds} 秒后重试。",
    "mfa_resend": "重新发送验证码",
    "mfa_sign_in_again": "请重新登录以获取新的验证码。",
    "mfa_send_by": "验证码发送方式",
    "mfa_settings": "两步验证设置",
    "mfa_sms": "短信",
    "mfa_sms_rate": "短信验证码每五分钟最多可重新发送一次。",
    "mfa_sms_unavailable_no_phone": "请先添加并确认电话号码。",
    "mfa_sms_unavailable_off": "无法使用短信验证码。",
    "mfa_verify": "验证",
    "mfa_verification_failed": "无法完成两步验证。",
    "modal_close": "确定",
    "idle_warning_title": "您的会话即将结束",
    "idle_warning_body": "为保护您的隐私，如果不选择保持登录，您将在 {seconds} 秒后退出登录。",
    "idle_stay_signed_in": "保持登录",
    "signed_out_idle_notice": "由于页面长时间无操作，您已退出登录。",
    "module_navigation": "门户网站模块",
    "mfa_method": "验证方式",
    "new_password": "新密码",
    "new_password_confirmation": "确认新密码",
    "next": "下一页",
    "no_email_passwords": (
        "暂无文档密码。您的诊所通过 myCarlos 以外的方式发送的加密文档"
        "（例如通过电子邮件发送的 PDF）的密码，会在诊所提供后显示在这里。"
    ),
    "no_matching_email_passwords": "没有符合条件的文档密码",
    "of": "/",
    "page": "页码",
    "password_label": "密码",
    "password_hidden": "已隐藏",
    "password_for": "{subject} 的密码",
    "password_confirmation": "确认密码",
    "password_invalid": "新密码不符合密码要求。",
    "password_mismatch": "两次输入的密码不一致。",
    "password_placeholder": "密码",
    "password_requirements": (
        "请使用至少 12 个字符。避免常见密码以及账户、诊所或个人信息；几个互不相关的词是不错的选择。"
    ),
    "password_reset_complete_error": "密码重置链接无效或已过期。",
    "password_reset_complete_heading": "设置新密码",
    "password_reset_forced": "您必须先重置密码才能登录。",
    "password_reset_link_sent": "如果账户信息相符，密码重置链接已通过电子邮件发送。",
    "password_reset_request_details": "请输入您的门户网站用户名以及在诊所登记的电子邮件地址。",
    "password_reset_request_heading": "重置您的密码",
    "password_reset_send": "发送重置链接",
    "password_reset_success": "您的密码已重置。请使用新密码登录。",
    "password_reset_success_heading": "密码已重置",
    "password_reset_update": "更新密码",
    "preferences": "偏好设置",
    "preferences_appearance": "外观",
    "preferences_appearance_legend": "配色方案",
    "appearance_system": "跟随系统",
    "appearance_light": "浅色",
    "appearance_dark": "深色",
    "appearance_high_contrast": "高对比度",
    "appearance_high_contrast_help": "文字和边框更醒目，焦点轮廓更粗。",
    "preferences_save": "保存偏好设置",
    "preferences_saved": "偏好设置已保存。",
    "preferences_save_failed": "无法保存您的选择，页面已恢复为之前的设置。",
    "preferences_language": "语言",
    "password_updated": "密码已更新",
    "patient_dashboard": "患者主页",
    "phone": "电话",
    "phone_required_for_sms": "选择短信时必填。",
    "phone_confirmation_code": "电话验证码",
    "confirm_phone": "确认电话号码",
    "resend_phone_confirmation": "重新发送验证码",
    "phone_confirmation_sent_to": "确认码已通过短信发送至 {number}。",
    "phone_confirmation_expired": "发送至 {number} 的确认码已过期。请重新发送验证码。",
    "previous": "上一页",
    "provider": "医疗人员",
    "provider_options_truncated": "仅列出部分医疗人员。请使用搜索框缩小结果范围。",
    "reveal": "显示",
    "reveal_failed": "无法显示密码。请重试。",
    "reveal_password_hint": "显示文档密码前，请输入您当前的账户密码。",
    "password_reset_temporarily_unavailable": "密码重置功能暂时不可用。请稍后再试。",
    "revealing": "正在显示…",
    "reset_filters": "清除筛选条件",
    "search": "搜索",
    "sent": "发送时间",
    "session_locked_details": (
        "诊所工作人员必须先解锁此账户，才能再次登录或重置密码。请联系诊所寻求帮助。"
    ),
    "request_failed_heading": "无法完成请求",
    "request_failed_details": (
        "门户网站无法完成该请求。这通常是因为页面打开时间过长，请返回门户网站后重试。"
    ),
    "service_busy_heading": "请求过多",
    "service_busy_details": "门户网站从此连接收到的请求过多。请稍等片刻后重试。",
    "service_maintenance_heading": "门户网站不可用",
    "service_maintenance_details": (
        "门户网站正在维护，暂时不可用。请稍后再试；如果您现在需要帮助，请联系诊所。"
    ),
    "service_name_default": "CARLOS 患者门户网站",
    "service_unavailable_heading": "门户网站暂时不可用",
    "service_unavailable_details": (
        "目前无法连接到门户网站。请几分钟后重试；如果您现在需要帮助，请联系诊所。"
    ),
    "session_locked_heading": "账户已锁定",
    "sign_in_aria_label": "登录",
    "sign_in_button": "登录",
    "sign_in_heading": "登录",
    "show_password": "显示密码",
    "source_code": "源代码",
    "subject": "主题",
    "unavailable": "不可用",
    "update_contact": "更新联系方式",
    "update_mfa": "更新两步验证",
    "update_password": "更新密码",
    "username": "用户名",
    "username_label": "用户名",
    "username_placeholder": "用户名",
    "username_unavailable": "该用户名不可用。",
    "verification_delivery_failed": "无法发送验证码。请重试。",
    "view_module": "打开",
    "outbound_mfa_email_subject": "您的 {service_name} 登录验证码",
    "outbound_mfa_email_intro": "您的 {service_name} 登录验证码是：",
    "outbound_mfa_email_expiry_other": (
        "此验证码将在 {minutes} 分钟后失效。请勿将此验证码告诉任何人。"
    ),
    "outbound_mfa_email_contact": "如果您没有尝试登录，请联系 {clinic_name}。",
    "outbound_reset_subject": "重置您的 {service_name} 密码",
    "outbound_reset_intro": "有人请求重置您的 {service_name} 账户密码。",
    "outbound_reset_link_lead": "请打开此链接以设置新密码：",
    "outbound_reset_expiry_other": "此链接将在 {minutes} 分钟后失效，且只能使用一次。",
    "outbound_reset_contact": "如果您没有请求重置，请联系 {clinic_name}。",
    "outbound_contact_change_subject": "{service_name} 的联系信息已更改",
    "outbound_contact_change_body": (
        "您的 {service_name} 账户的联系信息已更改。新的门户联系方式现已生效。诊所工作人员可能会另"
        "行核对 CARLOS 病历中的相应信息。"
    ),
    "outbound_contact_change_contact": "如果这不是您本人所做的更改，请立即联系 {clinic_name}。",
    "outbound_booking_prompt_subject": "您在 {service_name} 中有一条新消息",
    "outbound_booking_prompt_intro": "{clinic_name} 在 {service_name} 中给您发送了一条消息。",
    "outbound_sign_in_lead": "请登录后查看：",
    "outbound_booking_prompt_note": "消息仅在您登录后显示。",
    "outbound_not_expecting_contact": "如果您没有预期收到此邮件，请联系 {clinic_name}。",
    "outbound_booking_update_subject": "{service_name} 中有更新",
    "outbound_booking_update_intro": "{clinic_name} 更新了 {service_name} 中的一条消息。",
    "outbound_booking_update_note": "更新内容仅在您登录后显示。",
    "outbound_email_confirm_subject": "请确认您的新 {service_name} 电子邮件地址",
    "outbound_email_confirm_intro": "此地址被提供为 {service_name} 账户的新联系电子邮件。",
    "outbound_email_confirm_link_lead": "请打开此链接以确认：",
    "outbound_email_confirm_expiry_other": (
        "此链接将在 {hours} 小时后失效，且只能使用一次。在使用之前，账户仍保留原来的电子邮件地址。"
    ),
    "outbound_email_confirm_contact": "如果您没有预期收到此邮件，请忽略它或联系 {clinic_name}。",
    "outbound_email_requested_subject": "有人请求更改 {service_name} 的联系方式",
    "outbound_email_requested_intro": "有人请求更改您的 {service_name} 账户的联系方式。",
    "outbound_email_requested_body": (
        "目前尚未发生任何更改。只有在新的电子邮件地址确认后更改才会生效，在此之前，此地址仍会收到"
        "您的登录验证码和密码重置链接。"
    ),
    "outbound_email_requested_contact": "如果这不是您本人的请求，请立即联系 {clinic_name}。",
    "outbound_mfa_sms_other": (
        "您的 {service_name} 登录验证码是 {code}，{minutes} 分钟后失效。请勿告诉他人。如非本人请"
        "求，请联系 {clinic_name}。"
    ),
    # Self sign-up (carlos-portal#15).
    "sign_up_contact_clinic": (
        "如果诊所没有您的电子邮件地址，或登记的是旧地址，请先联系诊所，再申请账户。"
    ),
    "sign_up_details_invalid": (
        "请检查您的信息：输入健康卡号码、真实的出生日期和有效的电子邮件地址。"
    ),
    "sign_up_email": "诊所登记的电子邮件地址",
    "sign_up_email_hint": "仅用于核对您的信息。链接只会发送到诊所记录中已有的电子邮件地址。",
    "sign_up_heading": "申请门户网站账户",
    "sign_up_intro": (
        "请输入您的健康卡号码、出生日期以及诊所登记的电子邮件地址。如果这些信息与诊所的记录相符，"
        "您将收到一封电子邮件，其中包含完成账户设置的链接。"
    ),
    "sign_up_result": (
        "如果您的信息与我们的记录相符，我们已向您发送一封电子邮件，其中包含完成账户设置的链接。"
        "如果没有收到，请联系诊所。"
    ),
    "sign_up_result_heading": "已收到申请",
    "sign_up_submit": "申请账户",
    "sign_up_unavailable": "账户申请暂时无法使用。请稍后再试，或联系诊所。",
}

# The pages that link the myCarlos app to this portal.
MYCARLOS_TEXT: dict[str, str] = {
    "mycarlos_mfa_rate_limited": "登录验证码刚刚已发送。请稍候再重新获取。",
    "mycarlos_link": "关联 myCarlos",
    "mycarlos_devices": "已关联的设备",
    "mycarlos_instruction": (
        "请在 myCarlos 中选择「关联诊所」以关联到您的诊所门户网站，然后输入此关联码。"
    ),
    "mycarlos_code_label": "关联码",
    "mycarlos_lifetime": "此关联码仅可使用一次，有效期 10 分钟。请保持登录此门户网站。",
    "mycarlos_approval": "该设备还必须获得批准，才能接收文档。",
    "mycarlos_create": "创建关联码",
    "mycarlos_another": "再创建一个关联码",
    "mycarlos_linked": "关联时间",
    "mycarlos_last_seen": "上次连接",
    "mycarlos_devices_moved": "请在“关联 myCarlos”页面管理已关联的设备。",
    "mycarlos_status_active": "活跃",
    "mycarlos_status_stale": "近期未见",
    "mycarlos_devices_empty_title": "尚无已关联的设备",
    "mycarlos_devices_empty_body": "请创建关联码，然后在 myCarlos 中输入，将您的设备关联到此账户。",
    "mycarlos_remove_question": "要移除此设备吗？",
    "mycarlos_remove_effect": (
        "此设备将不再接收新文档。如需再次使用，请重新关联。已保存在 myCarlos 中的文档会保留在那里。"
    ),
    "mycarlos_remove": "移除设备",
    "mycarlos_remove_named": "移除设备：{name}",
    "mycarlos_keep": "保留设备",
    "mycarlos_paused": "由于错误关联码次数过多，关联已暂停。请稍后再试。",
    "mycarlos_unavailable": "关联功能不可用。请联系您的诊所。",
    "mycarlos_removed": "设备已移除。",
    "mycarlos_not_seen": "尚未连接",
    "mycarlos_mfa_required": "关联或移除设备前，请先验证您的登录。",
    "mycarlos_verify": "验证登录",
    "mycarlos_portal_address": "门户网站网址",
    "mycarlos_qr_label": "在 myCarlos 中扫描",
    "mycarlos_qr_alt": "用于将 myCarlos 关联到此门户网站的二维码。",
    "mycarlos_qr_unavailable": "二维码不可用。如果您无法使用此门户网站网址，请联系您的诊所。",
}
