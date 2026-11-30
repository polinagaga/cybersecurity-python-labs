# Лабораторна робота №4: Інтеграція із зовнішніми Web API та автоматизоване тестування

## Варіант №7
* **Критерій відбору (`review`):** базова оцінка CVSS v3.1 `baseScore >= 7.0` та значення метрики `availabilityImpact == "HIGH"`.
* **Інші стани:**
  * `other` — даних достатньо, але умова варіанта не виконується;
  * `insufficient_data` — відсутній статус вразливості, оцінка CVSS v3.1 або поле `availabilityImpact`;
  * `rejected` — запис має статус `Rejected`;
  * `not_found` — вразливість не знайдено у відповіді NVD.

## Встановлення залежностей
```powershell
python -m pip install -r requirements.txt