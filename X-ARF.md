# X-ARF

IntelMQ-Mailgen is supposed to be capable of the generation of E-Mail in X-ARF format.
Although X-ARF is capable of containing multiple events in one E-Mail (Bulk), the most common scenario seems to be the Plain X-ARF message which does only contain one single event. This Plain message shall be the first type of
X-ARF supported by IntelMQ-Mailgen.


## Data

In order to generate X-ARF, we need to have a look at the incoming data for IntelMQ. A common input is data from Shadowserver.

```
#EXAMPLE DATA -- IP's and ASN where pseudonomized

"timestamp","ip","port","asn","geo","region","city","hostname","type","infection","url","agent","cc_ip","cc_port","cc_asn","cc_geo","cc_dns","count","proxy","application","p0f_genre","p0f_detail","machine_name","id","naics","sic","cc_naics","cc_sic","sector","cc_sector","ssl_cipher","family","tag","public_source"
"2016-07-24 00:00:01","198.51.100.4",,31334,"DE","BREMEN","BREMEN","198-51-100-4.example.net",,"bitdefender-ramnit",,,"198.51.100.182",,8075,"US",,,,,,,,,0,0,334111,357101,,"Communications",,,,
"2016-07-24 00:00:01","198.51.100.176",7960,3320,"DE","NORDRHEIN-WESTFALEN","BONN","198-51-100-176.example.net","udp","zeroaccess",,,"198.51.100.221",16471,22773,"US",,,,,,,,,0,0,517510,737415,,"Commercial Facilities",,,,
```

This data is read by IntelMQ and transformed into IntelMQ-Format:
```
# RESULT IN INTELMQ

# Dataset 1
{
	"classification.identifier": "botnet",
	"classification.taxonomy": "Malicious Code",
	"classification.type": "botnet drone",
	"destination.asn": 8075,
	"destination.geolocation.cc": "US",
	"destination.ip": "198.51.100.182",
	"extra": "{\"cc_naics\": \"334111\", \"cc_sector\": \"Communications\", \"cc_sic\": \"357101\"}",
	"feed.accuracy": 100.0,
	"feed.name": "Botnet-Drone-Hadoop",
	"feed.url": "file://localhost/tmp/sserver.csv",
	"malware.name": "bitdefender-ramnit",
	"raw": "THIS IS A VERY LONG BASE64 VALUE CONTAINING THE ORIGNAL CSV-ROW",
	"source.asn": 31334
	"source.geolocation.cc": "DE",
	"source.geolocation.city": "BREMEN",
	"source.geolocation.region": "BREMEN",
	"source.ip": "198.51.100.4",
	"source.reverse_dns": "198-51-100-4.example.net",
	"time.observation": "2017-02-07T08:14:05+00:00",
	"time.source": "2016-07-24T00:00:01+00:00",
}

# Dataset 2
{
	"classification.identifier": "botnet",
	"classification.taxonomy": "Malicious Code",
	"classification.type": "botnet drone",
	"destination.asn": 22773,
	"destination.geolocation.cc": "US",
	"destination.ip": "198.51.100.221",
	"destination.port": 16471,
	"extra": "{\"cc_naics\": \"517510\", \"cc_sector\": \"Commercial Facilities\", \"cc_sic\": \"737415\"}",
	"feed.accuracy": 100.0,
	"feed.name": "Botnet-Drone-Hadoop",
	"feed.url": "file://localhost/tmp/sserver.csv",
	"malware.name": "zeroaccess",
	"protocol.transport": "udp",
	"raw": "THIS IS A VERY LONG BASE64 VALUE CONTAINING THE ORIGNAL CSV-ROW",
	"source.asn": 3320
	"source.geolocation.cc": "DE",
	"source.geolocation.city": "BONN",
	"source.geolocation.region": "NORDRHEIN-WESTFALEN",
	"source.ip": "198.51.100.176",
	"source.port": 7960,
	"source.reverse_dns": "198-51-100-176.example.net",
	"time.observation": "2017-02-07T08:14:05+00:00",
	"time.source": "2016-07-24T00:00:01+00:00",
}
```

As we can see, this Data is reporting a `malicious-code` activity. We assume it is possible to map this to the X-ARF Report Type: `Malware-Attack`.


## Mapping

### Format independent Mapping
X-ARF Messages in different formats share a set of fields, these can be populated by Mailgen in some cases.
All Formats known to us contain:
```
Reported-From           reports@example.com
Report-ID               UUID@example.com
Date                    time.source # This is the value of IntelMQs time.source field, conversion to RFC 3339 not necessary
TLP                     none # This field cannot be determined, yet. The integration of TLP into IntelMQ is in discussion: https://github.com/certtools/intelmq/issues/252
User-Agent              IntelMQ-Mailgen # The User-Agent of the X-Arf generating Software
Attachment              none # If no Attachment exists, this must be none
Version                 0.2 # Most likely always 0.2, Version is Optional
Occurences              none # This field cannot be determined, its optional
```

### Format specific Map
In addition to the known fields from above the format `malware-attack` contains the fields:

```
Category:                       abuse # This is a constant field, no Mapping to an IntelMQ Field is necessary
Report-Type:                    malware-attack # This is a constant field, no Mapping to an IntelMQ Field is necessary
Schema-URL:                     http://x-arf.org/schema/abuse_malware-attack_0.1.4.json
Source:                         source.ip # This is the value of the IntelMQ-Field source.ip
Source-Type:                    calculated_field # This field needs to be set to ipv4 or ipv6 depending on source.ip
Destination-System:             none # Cannot be determined
Download-Link:                  none # Cannot be determined
Download-Port:                  none # Cannot be determined
Malware-MD5:                    malware.hash.md5 # This is the value of the IntelMQ-Field malware.hash.md5, it does not exist in shadowserver data
Antivirus-Result:               none # Cannot be determined
Antivirus-Vendor:               none # Cannot be determined
Feedback-Link:                  none # Cannot be determined
```

## Result
When mapping the aforementioned data according to these two maps, the following two datasets are the result
(without X-ARF specific headers and MIME encoding / boundaries)

Dataset 1:
```
Schema-URL: http://x-arf.org/schema/abuse_malware-attack_0.1.4.json
Category: abuse
Report-Type: malware-attack
Reported-From: mail@example.com
Report-ID: TicketNumber#4711@example.com
User-Agent: IntelMQ-Mailgen
Date: 2016-07-24T00:00:01+00:00
Source: 198.51.100.4
Source-Type: ipv4
Attachment: none
```

Dataset 2:
```
Schema-URL: http://x-arf.org/schema/abuse_malware-attack_0.1.4.json
Category: abuse
Report-Type: malware-attack
Reported-From: mail@example.com
Report-ID: TicketNumber#0815@example.com
User-Agent: IntelMQ-Mailgen
Date: 2016-07-24T00:00:01+00:00
Source: 198.51.100.176
Source-Type: ipv4
Attachment: none
```

We can see a lot of information of the originating event is lost in the 
conversion. Thus it seems to be reasonable to add this data as an attachment.
When adding data, it needs to be taken into account that not every field 
within IntelMQ is allowed to be shared.

How this data is attached to the Message the best way needs to be determined.