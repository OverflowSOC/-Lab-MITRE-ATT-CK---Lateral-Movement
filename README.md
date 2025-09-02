#   Lab: MITRE ATT&CK - Lateral Movement

# Objective

Utilize Wireshark to recognize the Remote Services lateral movement technique in packet captures and identify suspicious activities. Learn to analyze how this lateral movement technique appears in packet captures and understand the interpretation of the SMB Protocol.

-Lab Preparation-

Download the file Lateral-Movement.zip

SHA256: ED8DA93655CB4EF19BA98D95375C38DBF7AA1BA767BF763C692C6CE894267344

Wireshark installed and configured  (I am using version 4.2.4)

# Lab Answers

1) How many text files were transferred?
Answer: Text files transferred: 3

2) What did these files contain?
Answer: File content: user, job, phone number and credit card

3) What account was used to connect and create a service?
Answer: Account: kporter

4) What was the name of the service that was created?
Answer: Service name: googleupdate

5) What is the executable that was responsible for this service?
Answer: Filename: googleupdate.exe

6) What is the SHA256 file hash for this file?
Answer: Hash: cc14df781475ef0f3f2c441d03a622ea67cd86967526f8758ead6f45174db78e

# Recap of Findings

I retrieved three text files—Maple.txt, Orbis.txt, and Zakum.txt—from 192.168.1.104 to 192.168.1.101 on 2024-02-02 at 15:43:12 UTC. These files contained sensitive information, including user details, job roles, phone numbers, and credit card data. I observed the use of PsExec from the user kporter, originating from 192.168.1.101 to 192.168.1.104, which created a service named googleupdate. Additionally, I identified an executable named googleupdate.exe, which was determined to be psexesvc.exe (PsExec Service).

# Lab Takeaways

While analyzing a PCAP involving the SMB2 protocol, I found it can be complex and overwhelming. However, by focusing on key fields, I was able to effectively follow the chain of events and interpret the data. I recommend learning more about named pipes, as they are commonly used in malware for inter-process communication, particularly with tools like Cobalt Strike. I also utilized Wireshark to export files, enabling further OSINT or analysis to gather additional insights.

# Key Fields

   - Tree Connect Request: Sent by a client to request access to a specific share on the server.

   - Create Request: Sent by a client to request the creation of or access to a file.

  -  OpenServiceW Request: Opens a service.

  -  Session Setup Request: Sent by the client to establish a new authenticated session within an existing or new SMB2 protocol.

  -  NetShareGetInfo: Obtains information about a requested network share.

## ⚡ Lab Step-By-Step – Network Service Discovery via PCAP  

### 🔍 Step 1: MITRE ATT&CK Mapping  
- Navigate to the **MITRE ATT&CK Framework**.  
- Under the **Discovery** tactic, select the technique:  
  - **T1046 – Network Service Discovery**  
- 📖 This technique highlights how adversaries leverage **third-party tools** (e.g., Nmap) to:  
  - Discover additional assets in an environment  
  - Identify **open ports & services**  
  - Pinpoint potential vulnerabilities for exploitation  

### 🛠️ Why This Matters  
- Network scans like this often **precede lateral movement or privilege escalation**.  
- By analyzing these scans, defenders can detect:  
  - **Unauthorized reconnaissance**  
  - **Misconfigured systems** exposing unnecessary services  
  - Early indicators of compromise (**IOC**) before actual exploitation  

⚠️ **Defender Insight**: Always baseline normal discovery activity (from vulnerability scanners, IT monitoring, etc.) to distinguish legitimate activity from malicious reconnaissance.  


<img width="624" height="356" alt="Lateral movement lab" src="https://github.com/user-attachments/assets/9eeffdef-ab6f-4cef-a388-0038b4a00878" />

## 🧪 Lateral Movement (PCAP Analysis)

### 🔎Open PCAP & Review Capture Properties
1. Open the file **`Laterial-Movement.pcap`** in **Wireshark**.  
2. Navigate to **Statistics → Capture File Properties**.  
3. Note the following details:  
   - **First packet timestamp**: `2024-02-02 15:43:02 UTC`  
   - **Last packet timestamp**: `2024-02-02 15:44:36 UTC`  
   - **Capture duration**: **1 minute 34 seconds**  

✅ This gives us the timeframe of activity, which will be useful for correlating later with endpoint logs or SIEM data.

<img width="490" height="139" alt="1" src="https://github.com/user-attachments/assets/7a68dcfa-f3aa-48ad-bf48-b68b24d5208e" />

Next, we will look at the Protocol Hierarchy. We see a lot of protocols, but what is interesting to us for lateral movement is the SMB2 protocol. 
📝 **Note:** SMB2 is important because it’s commonly used for file sharing and remote administration in Windows, making it a frequent target for lateral movement.

<img width="747" height="245" alt="2" src="https://github.com/user-attachments/assets/abced76c-39c2-457c-bb43-a5e4a1ac6f51" />

Next, we will look at Conversations. Selecting IPv4 and sorting it by bytes. We see the top IP is 192.168.1.104 from 192.168.1.101.

<img width="650" height="170" alt="3" src="https://github.com/user-attachments/assets/75470dc5-0354-404c-b446-4b2cbe0328f3" />

Looking at the TCP tab and sorting that by bytes. We see that the top hits are using port 445, which is SMB.

<img width="606" height="170" alt="4" src="https://github.com/user-attachments/assets/faeb0c07-cbec-4cea-b910-747f3b0b3bef" />

### Filtering for SMB Traffic
Apply the filter **SMB** to the capture and you will see only 4 events. This is unusual because the Conversations tab showed significant activity over port **445**.  

The reason for this difference is that the original **SMB (Server Message Block)** protocol has been deprecated. Modern Windows systems primarily use **SMB2**, which is more efficient and secure, while still operating over port 445.  

It is important to note that SMB traffic may still appear occasionally, but in most environments today, the relevant protocol to investigate is **SMB2**.

<img width="754" height="115" alt="5" src="https://github.com/user-attachments/assets/fe7997b3-a8ab-41ee-aebf-cc271bcb9905" />

Using the filter SMB2,we see a total of 459 events displayed. The first event happened on packet number 54 on 2024-02-02 15:43:07 from 192.168.1.101 towards 192.168.1.104 on port 445.

<img width="754" height="357" alt="6" src="https://github.com/user-attachments/assets/b85e0656-ee78-4e56-8bcc-8a344bd80a5a" />

If we look at the Info column, we see what appears to be actions such as Tree Connect Request, Create Request, and many more.

<img width="745" height="541" alt="7" src="https://github.com/user-attachments/assets/a56bb458-04ae-48dd-b512-6b6a1b317d49" />

# Key SMB2 Operations of Interest

When analyzing **SMB2 traffic**, several operations are especially relevant for lateral movement investigations:

- **Tree Connect Request** → Client requests access to a specific share on the server.  
- **Create Request** → Client requests either creation of or access to a file.  
- **OpenServiceW Request** → Opens a service on the remote system.  
- **Session Setup Request** → Client requests a new authenticated session within a new or existing SMB2 connection.  
- **NetShareGetInfo** → Retrieves information about a network share.  

---

## Default SMB Network Shares

Windows provides several **hidden administrative shares** by default:

| Share    | Description                                                                 |
|----------|-----------------------------------------------------------------------------|
| **IPC$** | Used for inter-process communication, often leveraged by RPC for commands.  |
| **C$**   | Maps directly to the **C:\\ drive** of the target machine.                  |
| **ADMIN$** | Maps to the **C:\\Windows** directory of the target machine.              |

---

## Practical Analysis in Wireshark

1. Go to **packet 54** in the PCAP.  
2. Observe the **Tree Connect Request** to `DESKTOP-CEO` for the hidden share **IPC$**.  
3. In the **Packet Details** pane, expand.
4. Right-click the **Tree** field and select **“Apply as Column”**.  
- This will display the share information in the main packet view for better visibility.  

<img width="752" height="365" alt="8" src="https://github.com/user-attachments/assets/186c7320-6080-4aff-a76e-79b5356d4ec8" />

A new column should appear in the packet list window called "Tree". This will contain information about the target network shares.

<img width="839" height="50" alt="9" src="https://github.com/user-attachments/assets/e50d00e5-09a2-49c4-b8a8-c2624f76d333" />

In the third event of our filtered results, we see a Create Request File for srvsvc aka Server Service. This is a named pipe, and named pipes are used to communicate between processes on the same computer. Add the filename as a column.

<img width="1316" height="740" alt="10" src="https://github.com/user-attachments/assets/4a7930f3-8453-49f5-8758-20f2961d6be7" />

A new column should appear in the packet list window called "filename". This will contain information about files/named pipes.

<img width="826" height="73" alt="11" src="https://github.com/user-attachments/assets/517a04d5-39ef-4842-987f-c40331f9cbe0" />

In packet 64, we see that the named pipe for server service was used to enumerate a network share pointing to \\desktop-ceo.

<img width="1157" height="653" alt="12" src="https://github.com/user-attachments/assets/5346ce2d-4927-4c00-b0de-89302b160f3e" />

Scrolling down, in packet 91 we see a request was made to obtain some information regarding the share: Clients.

<img width="1159" height="649" alt="13" src="https://github.com/user-attachments/assets/db474cfd-c609-4f78-8b07-c3ad64ef452e" />

In packet 136, we see 3 files: Maple.txt, Orbis.txt and Zakum.txt, that were sent to 192.168.1.101 from 192.168.1.104. This is how we can identify files being moved around. If this was a production environment, we would start to ask, “should the user on 192.168.1.101 have access to these 3 files?”

<img width="1158" height="650" alt="14" src="https://github.com/user-attachments/assets/fb02b2e8-6c5c-4293-a8d7-fc923526923c" />

 In packet 178, we see clear text information for a user called Taylor Manhattan. Right click the packet and follow this stream.

 <img width="1594" height="568" alt="15" src="https://github.com/user-attachments/assets/d3e0fbcf-b34b-488a-824d-06cec9360e50" />
<img width="1592" height="433" alt="16" src="https://github.com/user-attachments/assets/1eca19d8-e9f7-451a-9115-e0c9b0b00cc9" />

Although we cannot read much in the beginning, about mid-way through the file we see some clear text containing a name, job, phone number and credit card information. Again, this is how we can identify files moving laterally within our environment.

<img width="1591" height="746" alt="17" src="https://github.com/user-attachments/assets/7e473e63-5cf1-43da-92d2-262ad11f0ee3" />

Removing the tcp stream from my filter and search for smb2 again. In packet 485 we will see a session setup request where the user: kporter is being used to authenticate. Selecting this packet and under SMB2 Header > Session Id, we see the account name and the host which is DESKTOP-SALES.

<img width="1600" height="878" alt="18" src="https://github.com/user-attachments/assets/d2965681-de09-4d8c-8319-c0be551f1df5" />

Add both account name and host to our columns.

<img width="1134" height="274" alt="19" src="https://github.com/user-attachments/assets/553ad185-64ee-4ce7-8cb3-5984005f63a1" />

In packet 491, the account kporter requested to connect to the network share ADMIN$, which is C:\Windows, and requested a file called googleupdate.exe.

<img width="1243" height="700" alt="20" src="https://github.com/user-attachments/assets/d9bc80c6-a0e9-4f0b-aa51-77878db13c43" />

In packet 503, we see an ascii text of MZ, which is likely an executable file.  Which would need a Malware investigations in another lab.

<img width="1513" height="850" alt="21" src="https://github.com/user-attachments/assets/4573b867-4d53-4bd9-8ef9-c67c6d2a7c78" />

In packet 696 there was an OpenServiceW request, and if you recall, this action opens a service. Inside the packet details, we can identify the service name, which is googleupdate.

<img width="1185" height="465" alt="22" src="https://github.com/user-attachments/assets/612e88c2-1962-423a-9e59-71063332dc7f" />

Lastly, in packet 716 we see a filename for PSEXEC, which likely indicates that googleupdate.exe is PSEXEC or related to PSEXEC.

<img width="1187" height="660" alt="23" src="https://github.com/user-attachments/assets/fca9e8f9-a8e2-4d47-8343-87979f1752f2" />

We can confirm this by exporting SMB objects from this PCAP by clicking on File > Export Objects > SMB

<img width="442" height="470" alt="24" src="https://github.com/user-attachments/assets/acbec10e-961a-4d44-bcad-0e8f0c24ae52" />

Select the googleupdate.exe file and save it.

<img width="719" height="515" alt="25" src="https://github.com/user-attachments/assets/24dea7a9-1f5d-43f1-a1f7-c68f362c9d58" />

Get the file hash of the file by using the cmd Get-FileHash in PowerShell.

<img width="850" height="103" alt="26" src="https://github.com/user-attachments/assets/88f6e74e-cf8f-4676-ada0-e8562627a8d4" />

Search for the file hash using VirusTotal.

<img width="1288" height="583" alt="27" src="https://github.com/user-attachments/assets/063f36c1-c757-420d-ae75-42766aa5a6c8" />

At the time of this writing, we see one vendor detecting it as malicious. Looking at the DETAILS tab, we can see that this file is a PSExec Service.

<img width="1300" height="650" alt="28" src="https://github.com/user-attachments/assets/6976d1d9-fd75-43d8-bc79-32e3641bc65e" />
