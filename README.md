# 🌍 Azure Sentinel Workbook Visualizations | Cyber Range Project

This project showcases the use of **Microsoft Sentinel Workbooks** to visualize **security events** from multiple log sources using **world map heatmaps**.  
By leveraging **KQL queries** within **Log Analytics**, we can transform log data from **Entra ID**, **Azure Activity**, **VM logs**, and **Network Analytics** into **geospatial insights** — showing where authentication events, malicious traffic, and resource creations are happening globally.

> 🧠 **Goal:** Build interactive maps that help visualize attack surfaces, identify global login activity, and detect anomalies.

---

## 🧰 Tools & Environment
- **Platform:** Microsoft Azure Portal  
- **Services:** Microsoft Sentinel, Log Analytics Workspace  
- **Data Sources:** SigninLogs, DeviceLogonEvents, AzureActivity, AzureNetworkAnalytics_CL  
- **Time Range:** Last 30 Days  
- **Visualization:** Workbook World Maps  
- **Data Enrichment:** `ipv4_lookup` with `geoip` watchlist  

---

## ⚙️ Setup Steps
1. **Log into the Azure Portal**  
2. Navigate to **Microsoft Sentinel → Threat Management → Workbooks**  
3. Click **Add Workbook**  
4. Paste each query below in the **KQL editor** and select **Map visualization**  
5. Set **Time Range** to `Last 30 days`  
6. Upload the JSON data or run queries live  
7. Save each workbook with the listed names

📸 Below is a screenshot of all saved workbooks:

![Gallery](./Gallery.png)

---

## ✅ Entra ID (Azure) — Authentication Success

### 📊 KQL Query
```kql
SigninLogs
| where ResultType == 0
| summarize LoginCount = count() by Identity, Latitude = tostring(LocationDetails["geoCoordinates"]["latitude"]), Longitude = tostring(LocationDetails["geoCoordinates"]["longitude"]), City = tostring(LocationDetails["city"]), Country = tostring(LocationDetails["countryOrRegion"])
| project Identity, Latitude, Longitude, City, Country, LoginCount, friendly_label = strcat(Identity, " - ", City, ", ", Country)
```

### 📸 Visualization
| Query Execution | World Map |
|------------------|-------------|
| ![Authentication Success Query](./Authentication%20Success-Query.png) | ![Authentication Success Map](./Authentication%20Success-Map.png) |

---

## ❌ Entra ID (Azure) — Authentication Failures

### 📊 KQL Query
```kql
SigninLogs
| where ResultType != 0 and Identity !contains "-"
| summarize LoginCount = count() by Identity, Latitude = tostring(LocationDetails["geoCoordinates"]["latitude"]), Longitude = tostring(LocationDetails["geoCoordinates"]["longitude"]), City = tostring(LocationDetails["city"]), Country = tostring(LocationDetails["countryOrRegion"])
| order by LoginCount desc
| project Identity, Latitude, Longitude, City, Country, LoginCount, friendly_label = strcat(Identity, " - ", City, ", ", Country)
```

### 📸 Visualization
| Query Execution | World Map |
|------------------|-------------|
| ![Authentication Failures Query](./Authentication%20Failures-Query.png) | ![Authentication Failures Map](./Authentication%20Failures-Map.png) |

---

## 🧱 Azure Resource Creation Activity

### 📊 KQL Query
```kql
// Only works for IPv4 Addresses
let GeoIPDB_FULL = _GetWatchlist("geoip");
let AzureActivityRecords = AzureActivity
| where not(Caller matches regex @"^[{(]?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}[)}]?$")
| where CallerIpAddress matches regex @"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"
| where OperationNameValue endswith "WRITE" and (ActivityStatusValue == "Success" or ActivityStatusValue == "Succeeded")
| summarize ResouceCreationCount = count() by Caller, CallerIpAddress;
AzureActivityRecords
| evaluate ipv4_lookup(GeoIPDB_FULL, CallerIpAddress, network)
| project Caller, 
          CallerPrefix = split(Caller, "@")[0],
          CallerIpAddress, 
          ResouceCreationCount, 
          Country = countryname, 
          Latitude = latitude, 
          Longitude = longitude, 
          friendly_label = strcat(split(Caller, "@")[0], " - ", cityname, ", ", countryname)
```

### 📸 Visualization
| Query Execution | World Map |
|------------------|-------------|
| ![Azure Resource Creation Query](./Azure%20Resource%20Creation-Query.png) | ![Azure Resource Creation Map](./Azure%20Resource%20Creation-Map.png) |

---

## 💻 VM Authentication Failures

### 📊 KQL Query
```kql
let GeoIPDB_FULL = _GetWatchlist("geoip");
DeviceLogonEvents
| where ActionType == "LogonFailed"
| order by TimeGenerated desc
| evaluate ipv4_lookup(GeoIPDB_FULL, RemoteIP, network)
| summarize LoginAttempts = count() by RemoteIP, City = cityname, Country = countryname, friendly_location = strcat(cityname, " (", countryname, ")"), Latitude = latitude, Longitude = longitude;
```

### 📸 Visualization
| Query Execution | World Map |
|------------------|-------------|
| ![VM Authentication Failures Query](./VM%20Authentication%20Failures-Query.png) | ![VM Authentication Failures Map](./VM%20Authentication%20Failures-Map.png) |

---

## 🚨 Malicious Traffic Entering the Network

### 📊 KQL Query
```kql
let GeoIPDB_FULL = _GetWatchlist("geoip");
let MaliciousFlows = AzureNetworkAnalytics_CL 
| where FlowType_s == "MaliciousFlow"
| order by TimeGenerated desc
| project TimeGenerated, FlowType = FlowType_s, IpAddress = SrcIP_s, DestinationIpAddress = DestIP_s, DestinationPort = DestPort_d, Protocol = L7Protocol_s, NSGRuleMatched = NSGRules_s;
MaliciousFlows
| evaluate ipv4_lookup(GeoIPDB_FULL, IpAddress, network)
| project TimeGenerated, FlowType, IpAddress, DestinationIpAddress, DestinationPort, Protocol, NSGRuleMatched, latitude, longitude, city = cityname, country = countryname, friendly_location = strcat(cityname, " (", countryname, ")")
```

### 📸 Visualization
| Query Execution | World Map |
|------------------|-------------|
| ![Malicious Query](./Malicious-Query.png) | ![Malicious Map](./Malicious-Map.png) |

---

## 🧭 Lessons Learned
- 🌐 You can visualize **any data with geographic coordinates**.
- 🛠️ These dashboards help SOC analysts **spot anomalies** quickly.
- 🧠 By comparing **success vs failure** or **resource creation vs malicious flow**, you gain deeper insight into:
  - Attack origins 🌍  
  - High-risk accounts 🧑‍💻  
  - Suspicious global patterns 📈  

---

## 🧩 Next Steps
- Add filters for **specific users, IPs, or event types**
- Include **trend charts** for time-based patterns
- Automate alerts from **KQL queries** to **Sentinel Analytics Rules**
- Build a **central dashboard** combining all maps

---

## 📁 Repository Structure
```
/assets
  ├── Authentication Success-Query.png
  ├── Authentication Success-Map.png
  ├── Authentication Failures-Query.png
  ├── Authentication Failures-Map.png
  ├── Azure Resource Creation-Query.png
  ├── Azure Resource Creation-Map.png
  ├── VM Authentication Failures-Query.png
  ├── VM Authentication Failures-Map.png
  ├── Malicious-Query.png
  ├── Malicious-Map.png
  ├── Gallery.png
README.md
```
