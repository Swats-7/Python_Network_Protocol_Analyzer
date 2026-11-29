# Network Protocol Analyzer 

# Description 
This is a custom command line network protocol analyzer.

# What is a network protocol analyzer or Packet Sniffer 
Data is being transported constantly to and from our devices, this data is transported across the internet or
local network in the form of data packets. These packets travel on different layers of the Open System Intercommunication 
Model. If we wish to inspect these packets as in inspect the network traffic flowing to and from our devices or networks,
we employ a tool called the Network Protocol Analyzer which allows us to analyze various things about these data packets like : 
the time when it was recieved or sent out, the content which it carries, the protocols its using, the source and destination addresses etc. This is especially useful in security tasks when one wants to monitor network traffic for suspicious activity. 

To read more about the OSI model check out [https://www.ibm.com/think/topics/osi-model](https://www.ibm.com/think/topics/osi-model)

## The Problem
Data flows in and out of our devices constantly, there must be a way to analyze this in real time for security reasons or general curiosity. Moreover most open source intrusion detection systems (which are built on top of network protocol analyzers) have limited customizability for personal use.

## How It Works

![SimpleFlowchart](images/SimpleFlowchart.png)

- On execution the program starts capturing data to and from your device.
- It prints the parsed data into the CLI until a person quits by pressing 'q'.
- The packets are printed as is unless a filter is specified. 

## Tech Stack 

- Python 3
- Scapy Library Python 

## Setup 

1. Installing python 

![python_install](images/python_install.png)

2. Clone the repository 

![git_clone](images/git_clone.png)

3. Change directories to the repo directory 

![cd](images/cd.png)

## Usage 

Once in the repo directory, the Packet Sniffer can be used without any options simply by using the following command : 

![pkt_sniffer_usage](images/pkt_sniffer_usage.png)

The output : 

![output](images/output.png)

To stop the program simply press q on the keyboard

The different options for the program and how to use them can be seen using the -h option in the command line : 

![help](images/help.png)

## Demo 
[Demo video](https://www.youtube.com/watch?v=vu-UbfDeeg0)

# Roadmap 

- -[X] added TCP/ ICMP/ UDP/ ARP filtering
- -[X] added Source/ Destination ip filtering 
- -[X] added better Command Line argument handling 
- -[X] added flag inspection
- -[X] added packet timestamps 
- -[X] added packet header extraction 
- -[X] added graceful termination 
- -[X] added reading and writing packet capture files 
- -[ ] added export to CSV/ JSON files 
- -[ ] added terminal animations 
- -[ ] created a GUI 
